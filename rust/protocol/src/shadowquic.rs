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
//! 密钥交换首发 X25519+secp256r1+secp384r1 三组
//! key_share（与 rustls 客户端同形）：官方 JLS 服务端
//! 明确拒绝已认证连接的 HelloRetryRequest（转上游
//! 伪装，0.4.16 自搭强制 HRR 实测），故不能靠 HRR
//! 补份额，三组份额齐备使服务端任一偏好组都无需
//! HRR。客户端仍实现 RFC 8446 HRR 处理（其他 JLS
//! 实现可能发出）：重发 ClientHello（新 fake random、
//! cookie 回带、transcript 换 synthetic message_hash、
//! PSK 报价保留并重算 binder、early_data 移除；HRR
//! 本身 random 为固定魔数不做 JLS 校验，最终
//! ServerHello 仍必须 JLS 校验通过才代理，不降级）。
//! 选已提供 share 的组/未声明组/二次 HRR 明确失败。
//! 0-RTT（zero-rtt=true 时）：NewSessionTicket 存入
//! 进程级票据缓存（按节点+凭据哈希键控、单次使用、
//! 上限 32 张），下次连接发 PSK + early_data 扩展与
//! 0-RTT keys（quinn into_0rtt）；JLS auth_data 口径
//! 与官方一致：random 与 PSK binders 均置零后算 fake
//! random，binder 再按 RFC 8446 对含 fake random 的
//! partial ClientHello 计算。服务端拒绝 early data
//! 时 quinn 自动以 1-RTT 重传流数据。票据仅在
//! max_early_data_size=0xffffffff（QUIC 口径）时存。
//! EncryptedExtensions/Certificate/CertificateVerify
//! 只解析跳过（JLS 成功替代证书链信任），Finished
//! 必须校验通过。

use std::any::Any;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

use crate::reality_tls::{CachedAead, Cipher};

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

// MARK: - 0-RTT 会话票据缓存（进程级）

const GROUP_X25519: u16 = 0x001D;
const GROUP_SECP256R1: u16 = 0x0017;
const GROUP_SECP384R1: u16 = 0x0018;
/// RFC 8446 HelloRetryRequest 固定 random。
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D,
    0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16,
    0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8,
    0x33, 0x9C,
];
/// 票据缓存上限（隧道内存约束：每张票据+参数 < 数 KB）。
const MAX_STORED_TICKETS: usize = 32;

struct StoredTicket {
    ticket: Vec<u8>,
    /// 由 resumption_master_secret 派生的 PSK。
    psk: Vec<u8>,
    cipher: Cipher,
    age_add: u32,
    lifetime_secs: u32,
    received: Instant,
    peer_params: TransportParameters,
}

static TICKET_STORE: Mutex<Vec<(String, StoredTicket)>> =
    Mutex::new(Vec::new());

/// 票据键：节点作用域（host:port）+ username + SNI +
/// password 哈希。密码变更即换键，旧票据不会被误用；
/// 明文密码不进缓存键。
fn ticket_store_key(
    scope: &str,
    username: &str,
    server_name: &str,
    password: &str,
) -> String {
    let digest = Sha256::digest(password.as_bytes());
    let hex = crate::front::hex_encode(&digest);
    format!("{scope}\0{username}\0{server_name}\0{hex}")
}

/// 取票据（单次使用：取出即删，防重放/关联）；过期
/// 票据顺带清理。lifetime 上限 7 天（RFC 8446）。
fn take_ticket(key: &str) -> Option<StoredTicket> {
    let mut store = TICKET_STORE.lock().unwrap();
    store.retain(|(_, t)| {
        t.received.elapsed()
            < Duration::from_secs(t.lifetime_secs.min(7 * 86400) as u64)
    });
    let pos = store.iter().position(|(k, _)| k == key)?;
    Some(store.remove(pos).1)
}

fn store_ticket(key: String, ticket: StoredTicket) {
    let mut store = TICKET_STORE.lock().unwrap();
    store.retain(|(k, _)| k != &key);
    store.push((key, ticket));
    while store.len() > MAX_STORED_TICKETS {
        store.remove(0);
    }
}

/// PSK 报价（ClientHello pre_shared_key 扩展内容）。
#[derive(Clone)]
struct PskOffer {
    ticket: Vec<u8>,
    obfuscated_age: u32,
    binder_len: usize,
}

/// 已报价 PSK 的密钥调度材料。
struct OfferedPsk {
    cipher: Cipher,
    early_secret: Vec<u8>,
    offer: PskOffer,
}

/// 用 early_secret 对 partial ClientHello 算 binder 并
/// 填入。transcript_prefix 为 HRR 时的 synthetic
/// message_hash + HRR（普通连接为空）。
fn fill_psk_binder(
    message: &mut [u8],
    binder_range: (usize, usize),
    cipher: Cipher,
    early_secret: &[u8],
    transcript_prefix: &[u8],
) {
    let binder_key = cipher.derive_secret(
        early_secret,
        "res binder",
        &cipher.empty_hash(),
    );
    // partial ClientHello：排除 binders 向量（含其长度
    // 字段与 binder 长度字节）。
    let partial_end = binder_range.0 - 3;
    let mut partial =
        Vec::with_capacity(transcript_prefix.len() + partial_end);
    partial.extend_from_slice(transcript_prefix);
    partial.extend_from_slice(&message[..partial_end]);
    let binder = cipher.finished_verify_data(
        &binder_key,
        &cipher.hash(&partial),
    );
    message[binder_range.0..binder_range.1].copy_from_slice(&binder);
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
/// cipher 构造时展开密钥调度并缓存（此前每 QUIC 包
/// new_from_slice 重做，约 1200B 包时占加密 CPU 一成+）。
struct AesPacketKey {
    aead: CachedAead,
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
            .aead
            .seal_in_place(&self.nonce(packet), payload, header)
            .expect("QUIC packet AEAD 加密不会失败");
        tag_storage.copy_from_slice(&tag);
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        // 原地解密：此前 decrypt 出新 Vec 再 clear+extend
        // 回填，每包一次分配 + 两次整包拷贝。
        if payload.len() < self.tag_len() {
            return Err(CryptoError);
        }
        let tag_at = payload.len() - self.tag_len();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&payload[tag_at..]);
        payload.truncate(tag_at);
        self.aead
            .open_in_place(&self.nonce(packet), payload, &tag, header)
            .map_err(|_| CryptoError)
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
/// 密钥调度缓存（此前每包软件 AES 全套扩展）。
struct AesHeaderKey {
    cipher: crate::shadowsocks::AesBlockCipher,
}

impl AesHeaderKey {
    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        let block: [u8; 16] = sample[..16]
            .try_into()
            .expect("sample 16 字节");
        let encrypted = self.cipher.encrypt_block(&block);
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
        Box::new(AesHeaderKey {
            cipher: crate::shadowsocks::AesBlockCipher::new(&hp),
        }),
        Box::new(AesPacketKey {
            aead: CachedAead::new(cipher, &key).expect("quic key"),
            iv,
        }),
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
    zero_rtt: bool,
    /// 票据作用域（host:port），与 username/SNI/密码
    /// 哈希共同键控 0-RTT 票据缓存。
    ticket_scope: String,
}

impl JlsClientConfig {
    pub fn new(
        username: String,
        password: String,
        alpn: Vec<String>,
        zero_rtt: bool,
        ticket_scope: String,
    ) -> Self {
        Self {
            username,
            password,
            alpn: alpn.into_iter().map(|s| s.into_bytes()).collect(),
            zero_rtt,
            ticket_scope,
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
            self.zero_rtt,
            &self.ticket_scope,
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

/// 临时密钥交换私钥（首发 X25519，HRR 后 EC 组）。
enum Ephemeral {
    X25519(x25519_dalek::StaticSecret),
    Ec(ring::agreement::EphemeralPrivateKey, u16),
}

impl Ephemeral {
    fn generate(group: u16) -> Result<(Self, Vec<u8>), String> {
        match group {
            GROUP_X25519 => {
                let secret = x25519_dalek::StaticSecret::from(
                    <[u8; 32]>::try_from(
                        crate::random_bytes(32).as_slice(),
                    )
                    .expect("32 字节"),
                );
                let public =
                    x25519_dalek::PublicKey::from(&secret);
                Ok((
                    Self::X25519(secret),
                    public.as_bytes().to_vec(),
                ))
            }
            GROUP_SECP256R1 | GROUP_SECP384R1 => {
                let algorithm = if group == GROUP_SECP256R1 {
                    &ring::agreement::ECDH_P256
                } else {
                    &ring::agreement::ECDH_P384
                };
                let private =
                    ring::agreement::EphemeralPrivateKey::generate(
                        algorithm,
                        &ring::rand::SystemRandom::new(),
                    )
                    .map_err(|_| {
                        "shadowquic EC 临时密钥生成失败".to_string()
                    })?;
                let public = private
                    .compute_public_key()
                    .map_err(|_| {
                        "shadowquic EC 公钥计算失败".to_string()
                    })?
                    .as_ref()
                    .to_vec();
                Ok((Self::Ec(private, group), public))
            }
            other => Err(format!(
                "shadowquic 不支持的 key share 组 {other:#06x}"
            )),
        }
    }

    fn agree(self, peer_share: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::X25519(secret) => {
                let peer: [u8; 32] =
                    peer_share.try_into().map_err(|_| {
                        "shadowquic X25519 key share 长度不符"
                            .to_string()
                    })?;
                let shared = secret.diffie_hellman(
                    &x25519_dalek::PublicKey::from(peer),
                );
                if shared.as_bytes().iter().all(|b| *b == 0) {
                    return Err(
                        "shadowquic X25519 共享密钥为零".into()
                    );
                }
                Ok(shared.as_bytes().to_vec())
            }
            Self::Ec(private, group) => {
                let algorithm = if group == GROUP_SECP256R1 {
                    &ring::agreement::ECDH_P256
                } else {
                    &ring::agreement::ECDH_P384
                };
                let peer = ring::agreement::UnparsedPublicKey::new(
                    algorithm,
                    peer_share,
                );
                ring::agreement::agree_ephemeral(
                    private,
                    &peer,
                    |secret| secret.to_vec(),
                )
                .map_err(|_| {
                    "shadowquic ECDH 共享密钥计算失败".to_string()
                })
            }
        }
    }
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
    ephemeral: Vec<(u16, Ephemeral)>,
    /// 重发 ClientHello（HRR）所需参数。
    server_name: String,
    alpn: Vec<Vec<u8>>,
    transport_params_bytes: Vec<u8>,
    session_id: [u8; 32],
    /// 当前 ClientHello 提供的 key_share 组集合。
    offered_share_groups: Vec<u16>,
    hrr_done: bool,
    hrr_cipher: Option<Cipher>,
    zero_rtt: bool,
    ticket_key: String,
    offered_psk: Option<OfferedPsk>,
    /// 0-RTT client early traffic secret（套件+secret）。
    early_traffic: Option<(Cipher, Vec<u8>)>,
    /// 票据记忆的对端 transport parameters（0-RTT 期
    /// quinn 必需，握手后以 EE 实值为准）。
    remembered_params: Option<TransportParameters>,
    psk_accepted: bool,
    early_accepted: bool,
    resumption_master_secret: Vec<u8>,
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
        zero_rtt: bool,
        ticket_scope: &str,
    ) -> Result<Self, String> {
        if server_name.is_empty()
            || server_name.parse::<std::net::IpAddr>().is_ok()
        {
            return Err("shadowquic SNI 须为伪装域名".into());
        }
        let ticket_key = ticket_store_key(
            ticket_scope,
            &username,
            &server_name,
            &password,
        );
        // 0-RTT：有未过期票据才报价 PSK + early data；
        // 无票据普通 1-RTT 握手（into_0rtt 自然失败回退）。
        let stored = if zero_rtt {
            take_ticket(&ticket_key)
        } else {
            None
        };
        let (offered_psk, remembered_params) = match stored {
            Some(ticket) => {
                let age_ms =
                    ticket.received.elapsed().as_millis() as u64;
                let obfuscated_age = (age_ms as u32)
                    .wrapping_add(ticket.age_add);
                let zeros = vec![0u8; ticket.cipher.hash_len()];
                let early_secret =
                    ticket.cipher.hkdf_extract(&zeros, &ticket.psk);
                (
                    Some(OfferedPsk {
                        cipher: ticket.cipher,
                        early_secret,
                        offer: PskOffer {
                            ticket: ticket.ticket,
                            obfuscated_age,
                            binder_len: ticket.cipher.hash_len(),
                        },
                    }),
                    Some(ticket.peer_params),
                )
            }
            None => (None, None),
        };
        let mut ephemeral = Vec::new();
        let mut shares: Vec<(u16, Vec<u8>)> = Vec::new();
        for group in [
            GROUP_X25519,
            GROUP_SECP256R1,
            GROUP_SECP384R1,
        ] {
            let (key, public) = Ephemeral::generate(group)?;
            ephemeral.push((group, key));
            shares.push((group, public));
        }
        let mut tp = Vec::new();
        params.write(&mut tp);
        let session_id: [u8; 32] =
            crate::random_bytes(32).try_into().expect("32 字节");
        let (mut hello, binder_range) = build_client_hello(
            &username,
            &password,
            &server_name,
            &alpn,
            &session_id,
            &shares,
            None,
            &tp,
            offered_psk.as_ref().map(|o| &o.offer),
            offered_psk.is_some(),
            zero_rtt,
        );
        let early_traffic = match (&offered_psk, binder_range) {
            (Some(offered), Some(range)) => {
                fill_psk_binder(
                    &mut hello,
                    range,
                    offered.cipher,
                    &offered.early_secret,
                    &[],
                );
                let secret = offered.cipher.derive_secret(
                    &offered.early_secret,
                    "c e traffic",
                    &offered.cipher.hash(&hello),
                );
                Some((offered.cipher, secret))
            }
            _ => None,
        };
        Ok(Self {
            username,
            password,
            stage: Stage::Start,
            transcript: hello.clone(),
            outbox: hello,
            pending_keys: None,
            inbox: Vec::new(),
            ephemeral,
            server_name,
            alpn,
            transport_params_bytes: tp,
            session_id,
            offered_share_groups: vec![
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
            ],
            hrr_done: false,
            hrr_cipher: None,
            zero_rtt,
            ticket_key,
            offered_psk,
            early_traffic,
            remembered_params,
            psk_accepted: false,
            early_accepted: false,
            resumption_master_secret: Vec::new(),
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
        if message.len() < 4 + 2 + 32 {
            return self.fail("shadowquic ServerHello 过短".into());
        }
        let fake_random: [u8; 32] = message[6..38]
            .try_into()
            .expect("32 字节");
        // HelloRetryRequest：random 为固定魔数，不做 JLS
        // 校验（最终 ServerHello 仍须校验）；其余降级
        // 哨兵后缀明确拒绝。
        if fake_random == HRR_RANDOM {
            return self.process_hello_retry_request(message);
        }
        if is_illegal_fake_random(&fake_random) {
            return self.fail(
                "shadowquic 服务端要求降级（哨兵 random），拒绝"
                    .into(),
            );
        }
        // JLS 校验：random 置零的整条消息为 auth_data。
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
            .map_err(protocol_violation)?;
        if parsed.session_id != self.session_id {
            return self.fail(
                "shadowquic ServerHello session_id 未回显".into(),
            );
        }
        let cipher = Cipher::from_id(parsed.cipher_suite)
            .filter(|c| *c != Cipher::ChaChaSha256)
            .ok_or_else(|| {
                protocol_violation(
                    "shadowquic 服务端选了未提供的 cipher suite"
                        .into(),
                )
            })?;
        if let Some(hrr_cipher) = self.hrr_cipher {
            if cipher != hrr_cipher {
                return self.fail(
                    "shadowquic ServerHello 套件与 HRR 不一致"
                        .into(),
                );
            }
        }
        // PSK 选中（pre_shared_key 扩展，selected_identity
        // 必须为 0）：未报价却被选中即协议违规。
        let psk_selected = match parsed.psk_selected_identity {
            Some(0) => true,
            Some(_) => {
                return self.fail(
                    "shadowquic PSK selected_identity 不符".into(),
                )
            }
            None => false,
        };
        if psk_selected && self.offered_psk.is_none() {
            return self.fail(
                "shadowquic 服务端选中未报价的 PSK".into(),
            );
        }
        if !self
            .offered_share_groups
            .contains(&parsed.key_share_group)
        {
            return self.fail(
                "shadowquic 服务端选了未提供的 key share 组".into(),
            );
        }
        let pos = self
            .ephemeral
            .iter()
            .position(|(g, _)| *g == parsed.key_share_group)
            .ok_or_else(|| {
                protocol_violation(
                    "shadowquic 临时密钥缺失（握手状态不符）".into(),
                )
            })?;
        let (_, ephemeral) = self.ephemeral.swap_remove(pos);
        let shared = ephemeral
            .agree(&parsed.key_share)
            .map_err(protocol_violation)?;
        self.cipher = Some(cipher);
        self.psk_accepted = psk_selected;
        self.transcript.extend_from_slice(message);
        let transcript_hash = cipher.hash(&self.transcript);
        let zeros = vec![0u8; cipher.hash_len()];
        // PSK 被选中时 early_secret 来自 PSK（套件哈希
        // 必须与票据一致）；未选中按无 PSK 重新派生。
        let early_secret = if psk_selected {
            let offered = self.offered_psk.as_ref().expect("已校验");
            if offered.cipher != cipher {
                return self.fail(
                    "shadowquic PSK 套件与 ServerHello 不一致"
                        .into(),
                );
            }
            offered.early_secret.clone()
        } else {
            cipher.hkdf_extract(&zeros, &zeros)
        };
        let derived = cipher.derive_secret(
            &early_secret,
            "derived",
            &cipher.empty_hash(),
        );
        let handshake_secret =
            cipher.hkdf_extract(&derived, &shared);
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

    /// HelloRetryRequest：按被选组生成新 key_share 重发
    /// ClientHello。transcript 换 synthetic message_hash
    /// (CH1) + HRR + CH2；cookie 原样回带；early_data
    /// 扩展移除（0-RTT 被拒，quinn 以 1-RTT 重传）；
    /// PSK 仅在 HRR 选中时保留并按新 transcript 重算
    /// binder，未选中则丢弃报价。
    fn process_hello_retry_request(
        &mut self,
        message: &[u8],
    ) -> Result<(), TransportError> {
        if self.hrr_done {
            return self
                .fail("shadowquic 服务端二次 HelloRetryRequest".into());
        }
        let parsed = parse_server_hello(message)
            .map_err(protocol_violation)?;
        if parsed.session_id != self.session_id {
            return self.fail(
                "shadowquic HRR session_id 未回显".into(),
            );
        }
        let cipher = Cipher::from_id(parsed.cipher_suite)
            .filter(|c| *c != Cipher::ChaChaSha256)
            .ok_or_else(|| {
                protocol_violation(
                    "shadowquic HRR 选了未提供的 cipher suite"
                        .into(),
                )
            })?;
        // HRR key_share 扩展仅含被选组（2 字节）。
        let selected_group = parsed.key_share_group;
        if self.offered_share_groups.contains(&selected_group) {
            return self.fail(
                "shadowquic HRR 选了已提供 key_share 的组（非法）"
                    .into(),
            );
        }
        if !matches!(
            selected_group,
            GROUP_X25519 | GROUP_SECP256R1 | GROUP_SECP384R1
        ) {
            return self.fail(format!(
                "shadowquic HRR 选了未提供的组 {selected_group:#06x}"
            ));
        }
        let cookie = match &parsed.cookie {
            Some(cookie) if !cookie.is_empty() => {
                Some(cookie.clone())
            }
            Some(_) => {
                return self
                    .fail("shadowquic HRR cookie 为空".into())
            }
            None => None,
        };
        // CH2 不得撤回 PSK 报价（RFC 9846 §4.2.2，rustls
        // 服务端会拒绝）；无论 HRR 是否选中都保留并按新
        // transcript 重算 binder。
        let keep_psk = self.offered_psk.is_some();
        match parsed.psk_selected_identity {
            Some(0) if keep_psk => {}
            Some(_) => {
                return self.fail(
                    "shadowquic HRR PSK selected_identity 不符"
                        .into(),
                )
            }
            _ => {}
        }
        // synthetic transcript 前缀：message_hash(CH1)+HRR。
        // 当前 transcript 即 CH1 全文。
        let ch1_hash = cipher.hash(&self.transcript);
        let mut prefix = vec![0xFE, 0x00, 0x00, ch1_hash.len() as u8];
        prefix.extend_from_slice(&ch1_hash);
        prefix.extend_from_slice(message);
        let (ephemeral, public) = Ephemeral::generate(selected_group)
            .map_err(protocol_violation)?;
        let (mut hello, binder_range) = build_client_hello(
            &self.username.clone(),
            &self.password.clone(),
            &self.server_name.clone(),
            &self.alpn.clone(),
            &self.session_id,
            &[(selected_group, public)],
            cookie.as_deref(),
            &self.transport_params_bytes.clone(),
            if keep_psk {
                self.offered_psk.as_ref().map(|o| &o.offer)
            } else {
                None
            },
            false,
            self.zero_rtt,
        );
        if keep_psk {
            if let (Some(offered), Some(range)) =
                (&self.offered_psk, binder_range)
            {
                fill_psk_binder(
                    &mut hello,
                    range,
                    offered.cipher,
                    &offered.early_secret,
                    &prefix,
                );
            }
        }
        self.early_accepted = false;
        self.ephemeral = vec![(selected_group, ephemeral)];
        self.offered_share_groups = vec![selected_group];
        self.hrr_done = true;
        self.hrr_cipher = Some(cipher);
        self.transcript = prefix;
        self.transcript.extend_from_slice(&hello);
        self.outbox = hello;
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
                        // early_data 被接受的标志（空扩展）；
                        // PSK 未选中却出现即协议违规。未出现
                        // = early data 被拒，quinn 重传。
                        0x002A => {
                            if !self.psk_accepted || !data.is_empty()
                            {
                                return self.fail(
                                    "shadowquic EncryptedExtensions early_data 不符"
                                        .into(),
                                );
                            }
                            self.early_accepted = true;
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
                // resumption_master_secret 供 NST 派生 PSK
                // （transcript 含 client Finished）。
                let mut full_transcript = self.transcript.clone();
                full_transcript.extend_from_slice(&finished);
                self.resumption_master_secret = cipher.derive_secret(
                    &self.master_secret,
                    "res master",
                    &cipher.hash(&full_transcript),
                );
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

    /// NewSessionTicket：仅 zero-rtt 且
    /// max_early_data_size=0xffffffff（QUIC 0-RTT 口径）
    /// 时存票；解析失败/不合规静默丢弃（不影响已建立
    /// 连接，下次普通握手）。
    fn process_new_session_ticket(&mut self, message: &[u8]) {
        if !self.zero_rtt
            || self.resumption_master_secret.is_empty()
        {
            return;
        }
        let Some(cipher) = self.cipher else { return };
        let Some(peer_params) = self.peer_params.clone() else {
            return;
        };
        let Some(ticket) = parse_new_session_ticket(message) else {
            return;
        };
        if ticket.max_early_data != u32::MAX
            || ticket.lifetime_secs == 0
            || ticket.lifetime_secs > 7 * 86400
            || ticket.ticket.is_empty()
            || ticket.ticket.len() > 8192
        {
            return;
        }
        let psk = cipher.expand_label(
            &self.resumption_master_secret,
            "resumption",
            &ticket.nonce,
            cipher.hash_len(),
        );
        store_ticket(
            self.ticket_key.clone(),
            StoredTicket {
                ticket: ticket.ticket,
                psk,
                cipher,
                age_add: ticket.age_add,
                lifetime_secs: ticket.lifetime_secs,
                received: Instant::now(),
                peer_params,
            },
        );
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
        self.early_traffic
            .as_ref()
            .map(|(cipher, secret)| directional_keys(*cipher, secret))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        Some(self.early_accepted)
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
                    // NewSessionTicket：zero-rtt 时存票供
                    // 下次 0-RTT；其余握手后消息忽略。
                    if message[0] == 0x04 {
                        self.process_new_session_ticket(&message);
                    }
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
        // 握手前（0-RTT）quinn 需要票据记忆的参数；
        // EE 到达后以实值为准，握手完成仍缺失则报缺失
        // （不拿记忆值冒充）。
        if self.peer_params.is_some() {
            return Ok(self.peer_params.clone());
        }
        if self.stage == Stage::Done {
            return Ok(None);
        }
        Ok(self.remembered_params.clone())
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
        CachedAead::new(Cipher::Aes128Sha256, &KEY)
            .map(|aead| {
                aead.open_in_place(&NONCE, &mut [], tag, aad).is_ok()
            })
            .unwrap_or(false)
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
/// parameters）。psk 非空时追加 psk_key_exchange_modes
/// (+early_data) + pre_shared_key（必须最后，binder 先
/// 置零）；返回 (消息, binder 字节区间)。fake random 的
/// auth_data 为 random 与 binders 均置零的消息全文
/// （与官方 JLS 口径一致），binder 由调用方随后填入。
#[allow(clippy::too_many_arguments)]
fn build_client_hello(
    username: &str,
    password: &str,
    server_name: &str,
    alpn: &[Vec<u8>],
    session_id: &[u8; 32],
    shares: &[(u16, Vec<u8>)],
    cookie: Option<&[u8]>,
    transport_params: &[u8],
    psk: Option<&PskOffer>,
    early_data: bool,
    psk_modes: bool,
) -> (Vec<u8>, Option<(usize, usize)>) {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]); // random 占位
    body.push(32);
    body.extend_from_slice(session_id);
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
    // key_share: 首发三组份额（HRR 后仅被选组）
    let mut share = Vec::new();
    let entries_len: usize =
        shares.iter().map(|(_, b)| 2 + 2 + b.len()).sum();
    push_u16(&mut share, entries_len);
    for (group, bytes) in shares {
        share.extend_from_slice(&group.to_be_bytes());
        push_u16(&mut share, bytes.len());
        share.extend_from_slice(bytes);
    }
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
    // cookie（HRR 回带）
    if let Some(cookie) = cookie {
        let mut data = Vec::new();
        push_u16(&mut data, cookie.len());
        data.extend_from_slice(cookie);
        push_extension(&mut extensions, 0x002C, &data);
    }
    // psk_key_exchange_modes：zero-rtt 时始终发送——
    // 服务端只对声明 PSK 支持的客户端发 NewSessionTicket，
    // 首连不发则永远拿不到票据。
    if psk_modes {
        push_extension(&mut extensions, 0x002D, &[0x01, 0x01]);
    }
    let mut binder_range = None;
    if let Some(psk) = psk {
        if early_data {
            push_extension(&mut extensions, 0x002A, &[]);
        }
        // pre_shared_key（必须最后）：identities + binders
        // （binder 置零，fake random 算完后由调用方填）。
        let mut data = Vec::new();
        let identities_len = 2 + psk.ticket.len() + 4;
        push_u16(&mut data, identities_len);
        push_u16(&mut data, psk.ticket.len());
        data.extend_from_slice(&psk.ticket);
        data.extend_from_slice(&psk.obfuscated_age.to_be_bytes());
        push_u16(&mut data, 1 + psk.binder_len);
        data.push(psk.binder_len as u8);
        // binder 在最终消息中的偏移：消息头 4 + body 前段
        // （2+32+1+32+2+4+2 = 75）+ extensions 长度 2 +
        // 已有 extensions + 本扩展头 4 + data 内 binder 前
        // 偏移。extensions 总长含本扩展，先算总长。
        let ext_total = extensions.len() + 4 + data.len() + psk.binder_len;
        let binder_start = 4 + 75 + 2 + extensions.len() + 4
            + data.len();
        binder_range = Some((binder_start, binder_start + psk.binder_len));
        data.extend(std::iter::repeat_n(0u8, psk.binder_len));
        push_extension(&mut extensions, 0x0029, &data);
        debug_assert_eq!(extensions.len(), ext_total);
    }
    push_u16(&mut body, extensions.len());
    body.extend_from_slice(&extensions);
    let mut message = vec![0x01];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    // fake random（撞非法后缀换真随机重算；auth_data 为
    // random/binders 均置零的当前消息）
    loop {
        let random16: [u8; 16] =
            crate::random_bytes(16).try_into().expect("16 字节");
        let fake = jls_build_fake_random(
            username, password, &random16, &message,
        );
        if !is_illegal_fake_random(&fake) {
            message[6..38].copy_from_slice(&fake);
            return (message, binder_range);
        }
    }
}

struct ParsedServerHello {
    cipher_suite: u16,
    session_id: Vec<u8>,
    /// key_share 组；HRR 时扩展仅含组、key_share 为空。
    key_share_group: u16,
    key_share: Vec<u8>,
    cookie: Option<Vec<u8>>,
    psk_selected_identity: Option<u16>,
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
    take(32)?; // random（已 JLS/HRR 校验）
    let session_len = take(1)?[0] as usize;
    let session_id = take(session_len)?.to_vec();
    let suite_bytes = take(2)?;
    let cipher_suite =
        u16::from_be_bytes([suite_bytes[0], suite_bytes[1]]);
    take(1)?; // compression
    let extensions = parse_extensions(&body[cursor..])?;
    let mut supported_version = false;
    let mut key_share_group = 0u16;
    let mut key_share = Vec::new();
    let mut cookie = None;
    let mut psk_selected_identity = None;
    for (ext_type, data) in extensions {
        match ext_type {
            0x002B => {
                supported_version = data == [0x03, 0x04];
            }
            0x0033 => {
                if data.len() == 2 {
                    // HRR 形态：仅被选组。
                    key_share_group =
                        u16::from_be_bytes([data[0], data[1]]);
                } else if data.len() >= 4 {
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
                } else {
                    return Err(
                        "shadowquic key_share 截断".into()
                    );
                }
            }
            0x002C => {
                if data.len() < 2 {
                    return Err("shadowquic cookie 截断".into());
                }
                let len =
                    u16::from_be_bytes([data[0], data[1]]) as usize;
                if data.len() != 2 + len {
                    return Err("shadowquic cookie 长度不符".into());
                }
                cookie = Some(data[2..].to_vec());
            }
            0x0029 => {
                if data.len() != 2 {
                    return Err(
                        "shadowquic pre_shared_key 长度不符".into()
                    );
                }
                psk_selected_identity =
                    Some(u16::from_be_bytes([data[0], data[1]]));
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
        session_id,
        key_share_group,
        key_share,
        cookie,
        psk_selected_identity,
    })
}

struct ParsedTicket {
    lifetime_secs: u32,
    age_add: u32,
    nonce: Vec<u8>,
    ticket: Vec<u8>,
    max_early_data: u32,
}

/// 解析 NewSessionTicket；形态不符返回 None（丢弃）。
fn parse_new_session_ticket(message: &[u8]) -> Option<ParsedTicket> {
    let body = message.get(4..)?;
    let mut cursor = 0usize;
    let mut take = |count: usize| -> Option<&[u8]> {
        let out = body.get(cursor..cursor + count)?;
        cursor += count;
        Some(out)
    };
    let lifetime_secs =
        u32::from_be_bytes(take(4)?.try_into().ok()?);
    let age_add = u32::from_be_bytes(take(4)?.try_into().ok()?);
    let nonce_len = take(1)?[0] as usize;
    let nonce = take(nonce_len)?.to_vec();
    let ticket_len =
        u16::from_be_bytes(take(2)?.try_into().ok()?) as usize;
    let ticket = take(ticket_len)?.to_vec();
    let extensions = parse_extensions(&body[cursor..]).ok()?;
    let mut max_early_data = 0u32;
    for (ext_type, data) in extensions {
        if ext_type == 0x002A && data.len() == 4 {
            max_early_data =
                u32::from_be_bytes(data.try_into().ok()?);
        }
    }
    Some(ParsedTicket {
        lifetime_secs,
        age_add,
        nonce,
        ticket,
        max_early_data,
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
        let (hello, binder) = build_client_hello(
            "admin",
            "secret",
            "cloudflare.com",
            &[b"h3".to_vec()],
            &[5u8; 32],
            &[(GROUP_X25519, vec![9u8; 32])],
            None,
            &[0x01, 0x02, 0x03],
            None,
            false,
            false,
        );
        assert!(binder.is_none());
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

    #[test]
    fn client_hello_psk_binder_and_jls() {
        // PSK 报价：binder 在消息末尾、pre_shared_key 为
        // 最后扩展；JLS auth_data 为 random+binders 置零；
        // binder 按 RFC 8446 对 partial CH 可复算。
        let cipher = Cipher::Aes128Sha256;
        let psk = vec![7u8; 32];
        let zeros = vec![0u8; 32];
        let early_secret = cipher.hkdf_extract(&zeros, &psk);
        let offer = PskOffer {
            ticket: vec![0xAB; 100],
            obfuscated_age: 12345,
            binder_len: 32,
        };
        let (mut hello, binder_range) = build_client_hello(
            "admin",
            "secret",
            "cloudflare.com",
            &[b"h3".to_vec()],
            &[5u8; 32],
            &[(GROUP_X25519, vec![9u8; 32])],
            None,
            &[0x01, 0x02, 0x03],
            Some(&offer),
            true,
            true,
        );
        let range = binder_range.expect("binder 区间");
        assert_eq!(range.1, hello.len());
        assert!(hello[range.0..range.1].iter().all(|b| *b == 0));
        // JLS 校验（binder 置零口径）
        let fake: [u8; 32] = hello[6..38].try_into().unwrap();
        let mut auth = hello.clone();
        auth[6..38].fill(0);
        assert!(jls_check_fake_random(
            "admin", "secret", &fake, &auth
        ));
        // 填 binder 后复算一致，且 JLS 校验须先把 binder
        // 置零才通过（官方口径）。
        fill_psk_binder(
            &mut hello,
            range,
            cipher,
            &early_secret,
            &[],
        );
        let binder_key = cipher.derive_secret(
            &early_secret,
            "res binder",
            &cipher.empty_hash(),
        );
        let expected = cipher.finished_verify_data(
            &binder_key,
            &cipher.hash(&hello[..range.0 - 3]),
        );
        assert_eq!(&hello[range.0..range.1], &expected[..]);
        let mut auth2 = hello.clone();
        auth2[6..38].fill(0);
        assert!(!jls_check_fake_random(
            "admin", "secret", &fake, &auth2
        ));
        auth2[range.0..range.1].fill(0);
        assert!(jls_check_fake_random(
            "admin", "secret", &fake, &auth2
        ));
    }

    #[test]
    fn new_session_ticket_parse() {
        let mut body = Vec::new();
        body.extend_from_slice(&86400u32.to_be_bytes());
        body.extend_from_slice(&0xDEADBEEFu32.to_be_bytes());
        body.push(4);
        body.extend_from_slice(&[1, 2, 3, 4]);
        body.extend_from_slice(&3u16.to_be_bytes());
        body.extend_from_slice(&[9, 8, 7]);
        let mut ext = Vec::new();
        push_extension(
            &mut ext,
            0x002A,
            &u32::MAX.to_be_bytes(),
        );
        push_u16(&mut body, ext.len());
        body.extend_from_slice(&ext);
        let mut message = vec![0x04];
        message
            .extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        let parsed =
            parse_new_session_ticket(&message).expect("解析");
        assert_eq!(parsed.lifetime_secs, 86400);
        assert_eq!(parsed.age_add, 0xDEADBEEF);
        assert_eq!(parsed.nonce, vec![1, 2, 3, 4]);
        assert_eq!(parsed.ticket, vec![9, 8, 7]);
        assert_eq!(parsed.max_early_data, u32::MAX);
        assert!(parse_new_session_ticket(&[0x04, 0, 0, 2, 1, 2])
            .is_none());
    }

    fn make_session() -> JlsSession {
        JlsSession::new(
            "admin".into(),
            "secret".into(),
            "cloudflare.com".into(),
            vec![b"h3".to_vec()],
            &TransportParameters::read(Side::Client, &mut io::Cursor::new(&[][..])).unwrap(),
            false,
            "127.0.0.1:18443",
        )
        .expect("session")
    }

    fn craft_hrr(
        session_id: &[u8; 32],
        group: u16,
        cookie: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&HRR_RANDOM);
        body.push(32);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&[0x13, 0x01, 0x00]);
        let mut ext = Vec::new();
        push_extension(&mut ext, 0x002B, &[0x03, 0x04]);
        push_extension(&mut ext, 0x0033, &group.to_be_bytes());
        if let Some(cookie) = cookie {
            let mut data = Vec::new();
            push_u16(&mut data, cookie.len());
            data.extend_from_slice(cookie);
            push_extension(&mut ext, 0x002C, &data);
        }
        push_u16(&mut body, ext.len());
        body.extend_from_slice(&ext);
        let mut message = vec![0x02];
        message
            .extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        message
    }

    #[test]
    fn hrr_rebuilds_client_hello() {
        let mut session = make_session();
        let mut buf = Vec::new();
        assert!(session.write_handshake(&mut buf).is_none());
        let ch1 = buf.clone();
        // 模拟只提供 x25519 份额的旧形态 CH1。
        session.offered_share_groups = vec![GROUP_X25519];
        let hrr = craft_hrr(
            &session.session_id,
            GROUP_SECP256R1,
            Some(b"cookie-bytes"),
        );
        session.read_handshake(&hrr).expect("HRR 处理");
        let mut buf2 = Vec::new();
        assert!(session.write_handshake(&mut buf2).is_none());
        let ch2 = buf2;
        assert_eq!(ch2[0], 0x01);
        // session_id 不变、JLS fake random 有效、cookie 回带、
        // key_share 为 secp256r1（65 字节未压缩点）。
        assert_eq!(&ch2[39..71], &ch1[39..71]);
        let fake: [u8; 32] = ch2[6..38].try_into().unwrap();
        let mut auth = ch2.clone();
        auth[6..38].fill(0);
        assert!(jls_check_fake_random(
            "admin", "secret", &fake, &auth
        ));
        assert!(ch2
            .windows(b"cookie-bytes".len())
            .any(|w| w == b"cookie-bytes"));
        assert_eq!(session.offered_share_groups, vec![GROUP_SECP256R1]);
        // transcript = synthetic(CH1) + HRR + CH2
        let cipher = Cipher::Aes128Sha256;
        let mut expected = vec![0xFE, 0, 0, 32];
        expected.extend_from_slice(&cipher.hash(&ch1));
        expected.extend_from_slice(&hrr);
        expected.extend_from_slice(&ch2);
        assert_eq!(session.transcript, expected);
        // 二次 HRR 拒绝。
        assert!(session.read_handshake(&hrr).is_err());
    }

    #[test]
    fn hrr_illegal_groups_rejected() {
        // 选已提供 share 的 x25519：非法。
        let mut session = make_session();
        let mut buf = Vec::new();
        session.write_handshake(&mut buf);
        let hrr =
            craft_hrr(&session.session_id, GROUP_X25519, None);
        assert!(session.read_handshake(&hrr).is_err());
        // 选未提供组（x448）：拒绝。
        let mut session = make_session();
        let mut buf = Vec::new();
        session.write_handshake(&mut buf);
        let hrr = craft_hrr(&session.session_id, 0x001E, None);
        assert!(session.read_handshake(&hrr).is_err());
    }

    #[test]
    fn ticket_store_single_use() {
        let key = ticket_store_key(
            "127.0.0.1:1",
            "u",
            "example.com",
            "pw-test-single-use",
        );
        store_ticket(
            key.clone(),
            StoredTicket {
                ticket: vec![1, 2, 3],
                psk: vec![4; 32],
                cipher: Cipher::Aes128Sha256,
                age_add: 5,
                lifetime_secs: 3600,
                received: Instant::now(),
                peer_params: TransportParameters::read(Side::Client, &mut io::Cursor::new(&[][..])).unwrap(),
            },
        );
        let taken = take_ticket(&key).expect("取票");
        assert_eq!(taken.ticket, vec![1, 2, 3]);
        assert!(take_ticket(&key).is_none());
        // 密码不同键不同。
        assert_ne!(
            key,
            ticket_store_key(
                "127.0.0.1:1",
                "u",
                "example.com",
                "other"
            )
        );
    }
}
