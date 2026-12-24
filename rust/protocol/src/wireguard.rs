//! WireGuard 客户端（Rust）：Noise IKpsk2 握手、ChaCha20-Poly1305
//! 数据面、allowed-ips 最长前缀路由、persistent-keepalive、
//! rekey/握手重试、cookie reply（mac2）、重放窗口。
//!
//! 依据 WireGuard 公开协议文档（wireguard.com/protocol）与
//! 白皮书公式自研，未复制内核/wireguard-go 代码：
//! - Construction "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"，
//!   Identifier "WireGuard v1 zx2c4 Jason@zx2c4.com"；
//! - Kdf1/2/3 为 BLAKE2s HMAC 链；AEAD nonce = 0^32 ||
//!   counter_le64；mac1 key = Hash("mac1----" || 接收方静态
//!   公钥)，mac 为 keyed BLAKE2s 截断 16B；cookie 用
//!   XChaCha20-Poly1305，key = Hash("cookie--" || 公钥)，
//!   AAD 为触发它的 initiation 的 mac1；
//! - initiation 148B / response 92B / cookie 64B / transport
//!   头 16B，内层 IP 包填充到 16B 倍数，空包即 keepalive；
//! - 定时器：握手重试 5s+jitter、REKEY_AFTER_TIME 120s、
//!   REJECT_AFTER_TIME 180s、被动 keepalive 10s。
//!
//! TCP 经隧道需用户态 IP 栈：复用 workspace 同一 smoltcp
//! （与 tun2socks 内核同版本同静态库），但方向相反——
//! tun2socks 是 any_ip 终结入站 SYN，本模块是客户端栈
//! （self-ip 为源、主动 connect、UDP socket 发数据报）。
//! 限制：每节点一个栈实例、连接上限 128、每连接缓冲
//! 64KiB；域名目标优先经隧道内 dns-server 解析（A/AAAA），
//! 未配置 dns-server 时本地解析（可能泄漏域名到本地 DNS，
//! 与 Surge 无 dns-server 的 peer-to-peer 定位一致地在
//! README 注明）；ICMP 不转发。入站：listen-port 服务端
//! 模式（入站握手/漫游/peer 间转发）；allow-peer-access
//! 下 peer 入站 TCP/UDP 转本机同端口服务，端口限
//! wg-peer-passthrough-ports（未配置默认 80/443/22/8080，
//! 与 TCP 一致）；UDP 本机交付按 4 元组建 flow（上限
//! 128、队列 16、60s idle、payload <=2048B 不分片重组，
//! 回环/广播/组播目的与伪造源丢弃），本机服务看到的源
//! 为回环临时端口。
//!
//! underlying-proxy：WG 的 UDP 数据报可经前置节点中继
//! （chain::open_udp_relay_socket 的 UDP 中继面：socks5
//! UDP ASSOCIATE / ss / ssr UDP 会话，direct 为接口绑定
//! 直连）；每 peer 一条中继关联，发送目的为 peer 当前
//! endpoint（域名每次握手前重解析、地址变化重建关联；
//! 中继回包源地址作 endpoint 漫游更新）。无 UDP 中继面
//! 的前置（http/snell/trusttunnel/vless/trojan/vmess/
//! anytls/h2/naive/ssh）配置校验明确报错，不静默
//! 直连（hy2/tuic/shadowquic/wireguard/tailscale/
//! masque 前置经 UDP 中继面放行）。
//! listen-port 服务端模式与 underlying 互斥（中继关联
//! 无入站监听面），组合出现明确报错。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use blake2::digest::{Digest as _, FixedOutput, KeyInit as BlakeKeyInit};
use blake2::{Blake2s256, Blake2sMac};
use chacha20poly1305::aead::{Aead, AeadInPlace, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce};
use tokio::sync::mpsc;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::config::NodeConfig;
use crate::quic_client::{Event, EventSink};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";

pub const MSG_INITIATION: u8 = 1;
pub const MSG_RESPONSE: u8 = 2;
pub const MSG_COOKIE: u8 = 3;
pub const MSG_TRANSPORT: u8 = 4;

const REKEY_AFTER_SECS: u64 = 120;
const REJECT_AFTER_SECS: u64 = 180;
const HANDSHAKE_RETRY_SECS: u64 = 5;
const HANDSHAKE_ATTEMPT_LIMIT_SECS: u64 = 90;
const PASSIVE_KEEPALIVE_SECS: u64 = 10;
const REKEY_AFTER_MESSAGES: u64 = 1 << 60;

// MARK: - 基础密码学（BLAKE2s / HMAC / KDF / AEAD / X25519）

pub fn hash(data: &[u8]) -> [u8; 32] {
    Blake2s256::digest(data).into()
}

fn hash2(a: &[u8], b: &[u8]) -> [u8; 32] {
    Blake2s256::new()
        .chain_update(a)
        .chain_update(b)
        .finalize()
        .into()
}

/// BLAKE2s keyed MAC，输出 out_len 字节（16 或 32）。
fn mac(key: &[u8], data: &[u8], out_len: usize) -> Vec<u8> {
    // blake2 crate 的 Mac 类型以输出长度为类型参数；16/32 分别走
    // Blake2sMac<U16>/Blake2s256 的 keyed 构造。
    if out_len == 16 {
        let mut m = <Blake2sMac<blake2::digest::consts::U16> as BlakeKeyInit>::new_from_slice(key)
            .expect("mac key");
        blake2::digest::Update::update(&mut m, data);
        m.finalize_fixed().to_vec()
    } else {
        // HMAC-BLAKE2s（RFC 2104 构造，块长 64）。
        hmac_blake2s(key, data).to_vec()
    }
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&hash(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }
    let inner_hash = Blake2s256::new()
        .chain_update(ipad)
        .chain_update(data)
        .finalize();
    Blake2s256::new()
        .chain_update(opad)
        .chain_update(inner_hash)
        .finalize()
        .into()
}

fn kdf1(chain: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let t = hmac_blake2s(chain, input);
    hmac_blake2s(&t, &[0x01])
}

fn kdf2(chain: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let t = hmac_blake2s(chain, input);
    let out1 = hmac_blake2s(&t, &[0x01]);
    let mut buf = out1.to_vec();
    buf.push(0x02);
    let out2 = hmac_blake2s(&t, &buf);
    (out1, out2)
}

fn kdf3(chain: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let t = hmac_blake2s(chain, input);
    let out1 = hmac_blake2s(&t, &[0x01]);
    let mut buf = out1.to_vec();
    buf.push(0x02);
    let out2 = hmac_blake2s(&t, &buf);
    let mut buf = out2.to_vec();
    buf.push(0x03);
    let out3 = hmac_blake2s(&t, &buf);
    (out1, out2, out3)
}

fn aead_seal(key: &[u8; 32], counter: u64, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: plaintext, aad },
        )
        .expect("chacha seal")
}

fn aead_open(
    key: &[u8; 32],
    counter: u64,
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: ciphertext, aad },
        )
        .map_err(|_| "wireguard AEAD 解密失败".to_string())
}

fn dh(private: &[u8; 32], public: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*private);
    *secret
        .diffie_hellman(&PublicKey::from(*public))
        .as_bytes()
}

pub fn public_from_private(private: &[u8; 32]) -> [u8; 32] {
    *PublicKey::from(&StaticSecret::from(*private)).as_bytes()
}

fn random_key() -> [u8; 32] {
    let v = crate::random_bytes(32);
    let mut k = [0u8; 32];
    k.copy_from_slice(&v);
    k
}

/// TAI64N 时间戳（12B）：秒 = unix + 2^62 + 10，纳秒 BE。
pub fn tai64n_now() -> [u8; 12] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    tai64n(now.as_secs(), now.subsec_nanos())
}

pub fn tai64n(unix_secs: u64, nanos: u32) -> [u8; 12] {
    let secs = unix_secs + (1u64 << 62) + 10;
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&nanos.to_be_bytes());
    out
}

/// 密钥解析：base64（44 字符）或 64 hex。
pub fn parse_key(raw: &str) -> Option<[u8; 32]> {
    let raw = raw.trim();
    if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(out);
    }
    let decoded = crate::snell::base64_decode(raw)?;
    if decoded.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Some(out)
}

// MARK: - allowed-ips

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl IpNet {
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let (addr_str, prefix_str) = match raw.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (raw, None),
        };
        let addr: IpAddr = addr_str.trim().parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix_str {
            Some(p) => p.trim().parse::<u8>().ok()?,
            None => max,
        };
        if prefix > max {
            return None;
        }
        Some(Self { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// 最长前缀匹配选 peer 下标。
pub fn route_peer(peers_allowed: &[Vec<IpNet>], dst: IpAddr) -> Option<usize> {
    let mut best: Option<(u8, usize)> = None;
    for (i, nets) in peers_allowed.iter().enumerate() {
        for net in nets {
            if net.contains(dst)
                && best.map(|(p, _)| net.prefix > p).unwrap_or(true)
            {
                best = Some((net.prefix, i));
            }
        }
    }
    best.map(|(_, i)| i)
}

// MARK: - 配置校验

pub fn validate_config(cfg: &NodeConfig) -> Result<(), String> {
    if parse_key(&cfg.private_key).is_none() {
        return Err(
            "wireguard private-key 应为 32 字节密钥的 base64 或 64 hex".into(),
        );
    }
    if cfg.self_ip.is_empty() && cfg.self_ip_v6.is_empty() {
        return Err("wireguard 缺少 self-ip/self-ip-v6".into());
    }
    if !cfg.self_ip.is_empty()
        && cfg.self_ip.parse::<Ipv4Addr>().is_err()
    {
        return Err(format!("wireguard self-ip 无效：{}", cfg.self_ip));
    }
    if !cfg.self_ip_v6.is_empty()
        && cfg.self_ip_v6.parse::<Ipv6Addr>().is_err()
    {
        return Err(format!(
            "wireguard self-ip-v6 无效：{}",
            cfg.self_ip_v6
        ));
    }
    if cfg.mtu != 0 && !(576..=1420).contains(&cfg.mtu) {
        return Err(format!(
            "wireguard mtu={} 超出 576-1420（Surge 手册范围）",
            cfg.mtu
        ));
    }
    for dns in &cfg.dns_servers {
        if dns.parse::<IpAddr>().is_err() {
            return Err(format!(
                "wireguard dns-server 应为 IP 字面量：{dns}"
            ));
        }
    }
    if cfg.peers.is_empty() {
        return Err("wireguard 缺少 peer".into());
    }
    let mut seen_public: Vec<[u8; 32]> = Vec::new();
    for peer in &cfg.peers {
        if let Some(key) = parse_key(&peer.public_key) {
            if seen_public.contains(&key) {
                return Err(
                    "wireguard 多个 peer 使用相同 public-key，入站分发歧义"
                        .into(),
                );
            }
            seen_public.push(key);
        }
        if parse_key(&peer.public_key).is_none() {
            return Err(
                "wireguard peer public-key 应为 32 字节密钥的 base64 或 64 hex"
                    .into(),
            );
        }
        if !peer.preshared_key.is_empty()
            && parse_key(&peer.preshared_key).is_none()
        {
            return Err(
                "wireguard peer preshared-key 应为 32 字节密钥的 base64 或 64 hex"
                    .into(),
            );
        }
        if peer.allowed_ips.is_empty() {
            return Err("wireguard peer 缺少 allowed-ips".into());
        }
        for net in &peer.allowed_ips {
            if IpNet::parse(net).is_none() {
                return Err(format!(
                    "wireguard allowed-ips 无效：{net}"
                ));
            }
        }
        if peer.endpoint.is_empty() {
            if cfg.wg_listen_port == 0 {
                return Err(
                    "wireguard peer 缺少 endpoint（服务端模式请设置 listen-port）"
                        .into(),
                );
            }
        } else {
            parse_endpoint(&peer.endpoint)?;
        }
        if peer.keepalive > 65535 {
            return Err("wireguard keepalive 超出 0-65535".into());
        }
        if !peer.client_id.is_empty()
            && !(peer.client_id.len() == 6
                && peer.client_id.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Err("wireguard client-id 应为 3 字节 hex".into());
        }
    }
    // underlying-proxy：WG 数据报经前置 UDP 中继面
    // （socks5/ss/ssr/masque 通用与 WARP/hy2/tuic/
    // shadowquic/WireGuard/Tailscale，direct 为接口
    // 绑定直连）；
    // 其余前置无 UDP 中继面，明确报错，不静默直连。
    if let Some(underlying) = &cfg.underlying {
        use crate::config::ProtocolKind;
        if !matches!(
            underlying.protocol,
            ProtocolKind::Socks5
                | ProtocolKind::Ss
                | ProtocolKind::Ssr
                | ProtocolKind::Direct
                | ProtocolKind::Masque
                | ProtocolKind::Hysteria2
                | ProtocolKind::Tuic
                | ProtocolKind::Shadowquic
                | ProtocolKind::Wireguard
                | ProtocolKind::Tailscale
        ) {
            return Err(format!(
                "wireguard underlying-proxy 前置 {:?} 的 UDP 中继未实现（已实现 socks5/ss/ssr/masque 通用与 WARP/hy2/tuic/shadowquic/WireGuard/Tailscale 前置），不静默直连",
                underlying.protocol
            ));
        }
        if cfg.wg_listen_port != 0 {
            return Err(
                "wireguard listen-port 服务端模式不能与 underlying-proxy 组合（中继关联无入站监听面）"
                    .into(),
            );
        }
        // 前置自身再带 underlying：socks5 前置的 TCP 控制
        // 连接可链式（chain dial_tcp）；ss/ssr 前置的 UDP
        // 层不嵌套，chain 层明确报错，此处不重复拦截。
    }
    Ok(())
}

/// endpoint host:port（IPv6 须 [..]:port）。
pub fn parse_endpoint(raw: &str) -> Result<(String, u16), String> {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(format!("wireguard endpoint 无效：{raw}"));
        };
        let host = &rest[..close];
        let port_str = rest[close + 1..]
            .strip_prefix(':')
            .ok_or_else(|| format!("wireguard endpoint 缺少端口：{raw}"))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("wireguard endpoint 端口无效：{raw}"))?;
        if port == 0 {
            return Err(format!("wireguard endpoint 端口无效：{raw}"));
        }
        return Ok((host.to_string(), port));
    }
    let Some(colon) = raw.rfind(':') else {
        return Err(format!("wireguard endpoint 缺少端口：{raw}"));
    };
    let host = &raw[..colon];
    if host.is_empty() || host.contains(':') {
        return Err(format!(
            "wireguard endpoint 无效（IPv6 须加方括号）：{raw}"
        ));
    }
    let port: u16 = raw[colon + 1..]
        .parse()
        .map_err(|_| format!("wireguard endpoint 端口无效：{raw}"))?;
    if port == 0 {
        return Err(format!("wireguard endpoint 端口无效：{raw}"));
    }
    Ok((host.to_string(), port))
}

// MARK: - Peer 密码学状态机

struct Session {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_counter: u64,
    /// 我们选的索引（peer 发给我们时填 receiver）。
    our_index: u32,
    /// peer 选的索引（我们发送时填 receiver）。
    remote_index: u32,
    created: Instant,
    is_initiator: bool,
    /// responder 侧新会话须等首个 transport 包确认后才可发送。
    confirmed: bool,
    replay: ReplayWindow,
}

struct ReplayWindow {
    highest: Option<u64>,
    bitmap: [u64; 32], // 2048 位
}

impl ReplayWindow {
    fn new() -> Self {
        Self { highest: None, bitmap: [0; 32] }
    }

    /// 检查并记录 counter；重放/过旧返回 false。
    fn check(&mut self, counter: u64) -> bool {
        match self.highest {
            None => {
                self.highest = Some(counter);
                self.bitmap[0] = 1;
                true
            }
            Some(highest) => {
                if counter > highest {
                    let shift = counter - highest;
                    if shift >= 2048 {
                        self.bitmap = [0; 32];
                    } else {
                        // bitmap 左移 shift 位（bit0 = highest）。
                        let word_shift = (shift / 64) as usize;
                        let bit_shift = (shift % 64) as u32;
                        let mut next = [0u64; 32];
                        for i in (0..32).rev() {
                            let mut v = 0u64;
                            if i >= word_shift {
                                v = self.bitmap[i - word_shift] << bit_shift;
                                if bit_shift > 0 && i > word_shift {
                                    v |= self.bitmap[i - word_shift - 1]
                                        >> (64 - bit_shift);
                                }
                            }
                            next[i] = v;
                        }
                        self.bitmap = next;
                    }
                    self.bitmap[0] |= 1;
                    self.highest = Some(counter);
                    true
                } else {
                    let diff = highest - counter;
                    if diff >= 2048 {
                        return false;
                    }
                    let word = (diff / 64) as usize;
                    let bit = 1u64 << (diff % 64);
                    if self.bitmap[word] & bit != 0 {
                        return false;
                    }
                    self.bitmap[word] |= bit;
                    true
                }
            }
        }
    }
}

struct PendingHandshake {
    chain: [u8; 32],
    hash: [u8; 32],
    ephemeral_private: [u8; 32],
    our_index: u32,
    sent_at: Instant,
    first_sent_at: Instant,
    mac1: [u8; 16],
}

/// 单 peer 密码学状态机（传输无关，假 peer 测试直接驱动）。
pub struct PeerCrypto {
    static_private: [u8; 32],
    static_public: [u8; 32],
    peer_public: [u8; 32],
    preshared: [u8; 32],
    client_id: Option<[u8; 3]>,
    session: Option<Session>,
    /// 上一会话（仅接收，rekey 过渡期）。
    prev_session: Option<Session>,
    pending: Option<PendingHandshake>,
    last_timestamp: [u8; 12],
    cookie: Option<([u8; 16], Instant)>,
    pub last_send: Option<Instant>,
    pub last_recv: Option<Instant>,
    pub last_handshake: Option<Instant>,
}

impl PeerCrypto {
    pub fn new(
        static_private: [u8; 32],
        peer_public: [u8; 32],
        preshared: [u8; 32],
        client_id: Option<[u8; 3]>,
    ) -> Self {
        Self {
            static_public: public_from_private(&static_private),
            static_private,
            peer_public,
            preshared,
            client_id,
            session: None,
            prev_session: None,
            pending: None,
            last_timestamp: [0; 12],
            cookie: None,
            last_send: None,
            last_recv: None,
            last_handshake: None,
        }
    }

    pub fn has_session(&self) -> bool {
        self.session
            .as_ref()
            .map(|s| s.created.elapsed().as_secs() < REJECT_AFTER_SECS)
            .unwrap_or(false)
    }

    pub fn session_age_secs(&self) -> Option<u64> {
        self.session
            .as_ref()
            .map(|s| s.created.elapsed().as_secs())
    }

    /// 静默清除会话（空闲过期）：不产生日志/事件，
    /// 下次有流量时重新握手。
    pub fn clear_session(&mut self) {
        self.session = None;
        self.prev_session = None;
    }

    pub fn is_initiator_session(&self) -> bool {
        self.session.as_ref().map(|s| s.is_initiator).unwrap_or(false)
    }

    fn apply_client_id(&self, msg: &mut [u8]) {
        if let Some(id) = self.client_id {
            if msg.len() >= 4 {
                msg[1..4].copy_from_slice(&id);
            }
        }
    }

    fn mac1_key(&self, receiver_public: &[u8; 32]) -> [u8; 32] {
        hash2(LABEL_MAC1, receiver_public)
    }

    fn add_macs(&self, msg: &mut [u8], receiver_public: &[u8; 32]) {
        // msg 末尾 32B 预留 mac1||mac2；mac1 覆盖其之前全部。
        let len = msg.len();
        let key = self.mac1_key(receiver_public);
        let m1 = mac(&key, &msg[..len - 32], 16);
        msg[len - 32..len - 16].copy_from_slice(&m1);
        if let Some((cookie, at)) = &self.cookie {
            if at.elapsed().as_secs() < 120 {
                let m2 = mac(cookie, &msg[..len - 16], 16);
                msg[len - 16..].copy_from_slice(&m2);
                return;
            }
        }
        msg[len - 16..].fill(0);
    }

    fn verify_mac1(&self, msg: &[u8]) -> bool {
        if msg.len() < 32 {
            return false;
        }
        let key = self.mac1_key(&self.static_public);
        let expected = mac(&key, &msg[..msg.len() - 32], 16);
        expected == msg[msg.len() - 32..msg.len() - 16]
    }

    /// 发起握手（新 ephemeral）。返回 148B initiation。
    pub fn create_initiation(&mut self) -> Vec<u8> {
        self.create_initiation_with_ephemeral(random_key(), tai64n_now())
    }

    /// 固定 ephemeral/时间戳（向量测试）。
    pub fn create_initiation_with_ephemeral(
        &mut self,
        ephemeral_private: [u8; 32],
        timestamp: [u8; 12],
    ) -> Vec<u8> {
        let ephemeral_public = public_from_private(&ephemeral_private);
        let mut chain = hash(CONSTRUCTION);
        let mut hash_state = hash2(&chain, IDENTIFIER);
        hash_state = hash2(&hash_state, &self.peer_public);
        chain = kdf1(&chain, &ephemeral_public);
        hash_state = hash2(&hash_state, &ephemeral_public);
        let (c, key) = kdf2(&chain, &dh(&ephemeral_private, &self.peer_public));
        chain = c;
        let static_enc = aead_seal(&key, 0, &self.static_public, &hash_state);
        hash_state = hash2(&hash_state, &static_enc);
        let (c, key) =
            kdf2(&chain, &dh(&self.static_private, &self.peer_public));
        chain = c;
        let ts_enc = aead_seal(&key, 0, &timestamp, &hash_state);
        hash_state = hash2(&hash_state, &ts_enc);

        let our_index = crate::random_u32();
        let mut msg = Vec::with_capacity(148);
        msg.push(MSG_INITIATION);
        msg.extend_from_slice(&[0, 0, 0]);
        msg.extend_from_slice(&our_index.to_le_bytes());
        msg.extend_from_slice(&ephemeral_public);
        msg.extend_from_slice(&static_enc);
        msg.extend_from_slice(&ts_enc);
        msg.extend_from_slice(&[0u8; 32]);
        self.apply_client_id(&mut msg);
        self.add_macs(&mut msg, &self.peer_public);
        let mut mac1 = [0u8; 16];
        mac1.copy_from_slice(&msg[116..132]);
        let now = Instant::now();
        let first_sent_at = self
            .pending
            .as_ref()
            .map(|p| p.first_sent_at)
            .unwrap_or(now);
        self.pending = Some(PendingHandshake {
            chain,
            hash: hash_state,
            ephemeral_private,
            our_index,
            sent_at: now,
            first_sent_at,
            mac1,
        });
        self.last_send = Some(now);
        msg
    }

    /// 处理 response（92B），成功建立 initiator 会话。
    pub fn handle_response(&mut self, msg: &[u8]) -> Result<(), String> {
        if msg.len() != 92 || msg[0] != MSG_RESPONSE {
            return Err("wireguard response 长度/类型不符".into());
        }
        if !self.verify_mac1(msg) {
            return Err("wireguard response mac1 校验失败".into());
        }
        let remote_index =
            u32::from_le_bytes(msg[4..8].try_into().unwrap());
        let receiver_index =
            u32::from_le_bytes(msg[8..12].try_into().unwrap());
        let pending = self
            .pending
            .take()
            .ok_or("wireguard 收到无对应 initiation 的 response")?;
        if receiver_index != pending.our_index {
            self.pending = Some(pending);
            return Err("wireguard response receiver index 不符".into());
        }
        let ephemeral_public: [u8; 32] = msg[12..44].try_into().unwrap();
        let mut chain = kdf1(&pending.chain, &ephemeral_public);
        let mut hash_state = hash2(&pending.hash, &ephemeral_public);
        chain = kdf1(
            &chain,
            &dh(&pending.ephemeral_private, &ephemeral_public),
        );
        chain = kdf1(
            &chain,
            &dh(&self.static_private, &ephemeral_public),
        );
        let (c, tau, key) = kdf3(&chain, &self.preshared);
        chain = c;
        hash_state = hash2(&hash_state, &tau);
        let empty = aead_open(&key, 0, &msg[44..60], &hash_state)?;
        if !empty.is_empty() {
            return Err("wireguard response 空载荷不符".into());
        }
        let (send_key, recv_key) = kdf2(&chain, &[]);
        self.prev_session = self.session.take();
        self.session = Some(Session {
            send_key,
            recv_key,
            send_counter: 0,
            our_index: pending.our_index,
            remote_index,
            created: Instant::now(),
            is_initiator: true,
            confirmed: true,
            replay: ReplayWindow::new(),
        });
        self.last_handshake = Some(Instant::now());
        self.last_recv = Some(Instant::now());
        Ok(())
    }

    /// 处理 initiation（responder 侧，peer 主动 rekey/连接）。
    /// 成功返回 92B response；静态公钥不匹配本 peer 返回 Err。
    pub fn handle_initiation(&mut self, msg: &[u8]) -> Result<Vec<u8>, String> {
        if msg.len() != 148 || msg[0] != MSG_INITIATION {
            return Err("wireguard initiation 长度/类型不符".into());
        }
        if !self.verify_mac1(msg) {
            return Err("wireguard initiation mac1 校验失败".into());
        }
        let remote_index =
            u32::from_le_bytes(msg[4..8].try_into().unwrap());
        let ephemeral_public: [u8; 32] = msg[8..40].try_into().unwrap();
        let mut chain = hash(CONSTRUCTION);
        let mut hash_state = hash2(&chain, IDENTIFIER);
        hash_state = hash2(&hash_state, &self.static_public);
        chain = kdf1(&chain, &ephemeral_public);
        hash_state = hash2(&hash_state, &ephemeral_public);
        let (c, key) =
            kdf2(&chain, &dh(&self.static_private, &ephemeral_public));
        chain = c;
        let static_plain = aead_open(&key, 0, &msg[40..88], &hash_state)?;
        if static_plain != self.peer_public {
            return Err("wireguard initiation 静态公钥不匹配配置 peer".into());
        }
        hash_state = hash2(&hash_state, &msg[40..88]);
        let (c, key) =
            kdf2(&chain, &dh(&self.static_private, &self.peer_public));
        chain = c;
        let timestamp = aead_open(&key, 0, &msg[88..116], &hash_state)?;
        if timestamp.len() != 12
            || timestamp.as_slice() <= self.last_timestamp.as_slice()
        {
            return Err("wireguard initiation 时间戳重放".into());
        }
        self.last_timestamp.copy_from_slice(&timestamp);
        hash_state = hash2(&hash_state, &msg[88..116]);

        // 构造 response。
        let ephemeral_private = random_key();
        let ephemeral_public_r = public_from_private(&ephemeral_private);
        chain = kdf1(&chain, &ephemeral_public_r);
        hash_state = hash2(&hash_state, &ephemeral_public_r);
        chain = kdf1(
            &chain,
            &dh(&ephemeral_private, &ephemeral_public),
        );
        chain = kdf1(
            &chain,
            &dh(&ephemeral_private, &self.peer_public),
        );
        let (c, tau, key) = kdf3(&chain, &self.preshared);
        chain = c;
        hash_state = hash2(&hash_state, &tau);
        let empty_enc = aead_seal(&key, 0, &[], &hash_state);
        let (recv_key, send_key) = kdf2(&chain, &[]);
        let our_index = crate::random_u32();
        self.prev_session = self.session.take();
        self.session = Some(Session {
            send_key,
            recv_key,
            send_counter: 0,
            our_index,
            remote_index,
            created: Instant::now(),
            is_initiator: false,
            confirmed: false,
            replay: ReplayWindow::new(),
        });
        self.pending = None;
        self.last_handshake = Some(Instant::now());
        self.last_recv = Some(Instant::now());

        let mut resp = Vec::with_capacity(92);
        resp.push(MSG_RESPONSE);
        resp.extend_from_slice(&[0, 0, 0]);
        resp.extend_from_slice(&our_index.to_le_bytes());
        resp.extend_from_slice(&remote_index.to_le_bytes());
        resp.extend_from_slice(&ephemeral_public_r);
        resp.extend_from_slice(&empty_enc);
        resp.extend_from_slice(&[0u8; 32]);
        self.apply_client_id(&mut resp);
        self.add_macs(&mut resp, &self.peer_public);
        self.last_send = Some(Instant::now());
        Ok(resp)
    }

    /// 处理 cookie reply（64B），保存 cookie 供下次 mac2。
    pub fn handle_cookie(&mut self, msg: &[u8]) -> Result<(), String> {
        if msg.len() != 64 || msg[0] != MSG_COOKIE {
            return Err("wireguard cookie reply 长度/类型不符".into());
        }
        let receiver_index =
            u32::from_le_bytes(msg[4..8].try_into().unwrap());
        let pending = self
            .pending
            .as_ref()
            .ok_or("wireguard cookie 无对应 initiation")?;
        if receiver_index != pending.our_index {
            return Err("wireguard cookie receiver index 不符".into());
        }
        let nonce: [u8; 24] = msg[8..32].try_into().unwrap();
        let key = hash2(LABEL_COOKIE, &self.peer_public);
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
        let cookie = cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload { msg: &msg[32..64], aad: &pending.mac1 },
            )
            .map_err(|_| "wireguard cookie 解密失败".to_string())?;
        if cookie.len() != 16 {
            return Err("wireguard cookie 长度不符".into());
        }
        let mut c = [0u8; 16];
        c.copy_from_slice(&cookie);
        self.cookie = Some((c, Instant::now()));
        Ok(())
    }

    /// 构造 cookie reply（假 peer/测试用；生产客户端只接收）。
    pub fn make_cookie_reply(
        &self,
        receiver_index: u32,
        mac1: &[u8; 16],
        cookie: [u8; 16],
    ) -> Vec<u8> {
        let nonce_vec = crate::random_bytes(24);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&nonce_vec);
        let key = hash2(LABEL_COOKIE, &self.static_public);
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
        let sealed = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload { msg: &cookie, aad: mac1 },
            )
            .expect("cookie seal");
        let mut msg = Vec::with_capacity(64);
        msg.push(MSG_COOKIE);
        msg.extend_from_slice(&[0, 0, 0]);
        msg.extend_from_slice(&receiver_index.to_le_bytes());
        msg.extend_from_slice(&nonce);
        msg.extend_from_slice(&sealed);
        msg
    }

    /// 加密内层 IP 包（空 slice = keepalive）。
    pub fn encrypt_transport(
        &mut self,
        ip_packet: &[u8],
    ) -> Result<Vec<u8>, String> {
        let session = self
            .session
            .as_mut()
            .ok_or("wireguard 会话未建立")?;
        if session.created.elapsed().as_secs() >= REJECT_AFTER_SECS {
            return Err("wireguard 会话已过期，需重新握手".into());
        }
        if !session.confirmed {
            return Err("wireguard responder 会话待 key confirmation".into());
        }
        // 单次分配原地加密：此前 padded Vec + sealed Vec +
        // msg Vec 三次分配/两次拷贝；现在直接在 msg 尾部
        // 组装填充明文并 encrypt_in_place_detached，tag 写
        // 预留尾部，线格式不变。
        let padded_len = ip_packet.len().div_ceil(16) * 16;
        let counter = session.send_counter;
        session.send_counter += 1;
        let remote_index = session.remote_index;
        let send_key = session.send_key;
        let mut msg = vec![0u8; 16 + padded_len + 16];
        msg[0] = MSG_TRANSPORT;
        msg[4..8].copy_from_slice(&remote_index.to_le_bytes());
        msg[8..16].copy_from_slice(&counter.to_le_bytes());
        msg[16..16 + ip_packet.len()].copy_from_slice(ip_packet);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&send_key));
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &[],
                &mut msg[16..16 + padded_len],
            )
            .expect("chacha seal");
        msg[16 + padded_len..].copy_from_slice(&tag);
        self.apply_client_id(&mut msg);
        self.last_send = Some(Instant::now());
        Ok(msg)
    }

    /// 解密 transport 包，返回内层 IP 包（keepalive 为空 Vec）。
    pub fn decrypt_transport(
        &mut self,
        msg: &[u8],
    ) -> Result<Vec<u8>, String> {
        if msg.len() < 32 || msg[0] != MSG_TRANSPORT {
            return Err("wireguard transport 包不符".into());
        }
        let receiver_index =
            u32::from_le_bytes(msg[4..8].try_into().unwrap());
        let counter = u64::from_le_bytes(msg[8..16].try_into().unwrap());
        // 先试当前会话，再试上一会话（rekey 过渡）。
        let mut try_session = |session: &mut Session| -> Option<Vec<u8>> {
            if session.our_index != receiver_index {
                return None;
            }
            let plain =
                aead_open(&session.recv_key, counter, &msg[16..], &[]).ok()?;
            if !session.replay.check(counter) {
                return None;
            }
            session.confirmed = true;
            Some(plain)
        };
        let plain = match self.session.as_mut().and_then(&mut try_session) {
            Some(p) => p,
            None => match self.prev_session.as_mut().and_then(&mut try_session)
            {
                Some(p) => p,
                None => {
                    return Err(
                        "wireguard transport 解密/重放校验失败".into()
                    )
                }
            },
        };
        self.last_recv = Some(Instant::now());
        // 按 IP 头总长截断填充。
        Ok(truncate_ip_packet(plain))
    }

    pub fn pending_age_secs(&self) -> Option<u64> {
        self.pending
            .as_ref()
            .map(|p| p.sent_at.elapsed().as_secs())
    }

    pub fn pending_total_secs(&self) -> Option<u64> {
        self.pending
            .as_ref()
            .map(|p| p.first_sent_at.elapsed().as_secs())
    }

    pub fn clear_pending(&mut self) {
        self.pending = None;
    }

    /// 当前/上一会话的本端索引（listen socket 分发 transport 用）。
    pub fn session_indices(&self) -> Vec<u32> {
        let mut out = Vec::new();
        if let Some(session) = &self.session {
            out.push(session.our_index);
        }
        if let Some(session) = &self.prev_session {
            out.push(session.our_index);
        }
        out
    }

    pub fn send_counter(&self) -> u64 {
        self.session.as_ref().map(|s| s.send_counter).unwrap_or(0)
    }
}

fn truncate_ip_packet(mut packet: Vec<u8>) -> Vec<u8> {
    if packet.is_empty() {
        return packet;
    }
    match packet[0] >> 4 {
        4 if packet.len() >= 4 => {
            let total =
                u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total >= 20 && total <= packet.len() {
                packet.truncate(total);
            }
        }
        6 if packet.len() >= 6 => {
            let payload =
                u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let total = 40 + payload;
            if total <= packet.len() {
                packet.truncate(total);
            }
        }
        _ => {}
    }
    packet
}

// MARK: - 用户态 IP 栈（smoltcp 客户端方向）

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{
    Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium,
    RxToken, TxToken,
};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint,
};

struct StackDevice {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    mtu: usize,
}

struct StackRxToken(Vec<u8>);
impl RxToken for StackRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct StackTxToken<'a>(&'a mut Vec<Vec<u8>>);
impl TxToken for StackTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push(buf);
        result
    }
}

impl Device for StackDevice {
    type RxToken<'a> = StackRxToken;
    type TxToken<'a> = StackTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((StackRxToken(packet), StackTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(StackTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = Some(64);
        let mut checksum = ChecksumCapabilities::default();
        checksum.ipv4 = Checksum::Tx;
        checksum.tcp = Checksum::Tx;
        checksum.udp = Checksum::Tx;
        caps.checksum = checksum;
        caps
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackEvent {
    TcpConnected { id: u64 },
    TcpAccepted { id: u64, port: u16, dst: IpAddr },
    TcpData { id: u64, data: Vec<u8> },
    TcpClosed { id: u64 },
    TcpWritable { id: u64 },
    UdpData { id: u64, data: Vec<u8> },
}

struct TcpConn {
    handle: SocketHandle,
    connected: bool,
    closed_emitted: bool,
    pending_send: VecDeque<u8>,
    close_write_when_drained: bool,
    created: Instant,
    dst: IpAddr,
}

struct UdpConn {
    handle: SocketHandle,
    dst: IpAddr,
    dst_port: u16,
    local_port: u16,
}

const MAX_STACK_CONNS: usize = 128;
const TCP_BUFFER: usize = 64 * 1024;

/// 每 WireGuard 节点一个客户端 IP 栈。poll 产出待加密的
/// 内层 IP 包与连接事件；input_packet 喂解密后的内层包。
pub struct WgStack {
    iface: Interface,
    device: StackDevice,
    sockets: SocketSet<'static>,
    tcp_conns: HashMap<u64, TcpConn>,
    udp_conns: HashMap<u64, UdpConn>,
    /// listen socket（allow-peer-access 入站 TCP 监听与
    /// any_ip 终结用，见文件头）。
    listen_sockets: Vec<(SocketHandle, u16)>,
    /// any_ip 拦截（exit-node/advertise-routes 转发用）：
    /// 任意目的 IP 的 SYN 动态建 listen socket 终结。
    any_ip: bool,
    /// poll 复用 scratch：连接 id 列表与接收缓冲，避免每轮
    /// poll 多次 collect 分配 + 每连接 32/64KB 临时缓冲分配。
    scratch_ids: Vec<u64>,
    scratch_buf: Vec<u8>,
    next_accept_id: u64,
    next_local_port: u16,
    start: Instant,
    /// send_udp 失败累计（会话不存在/缓冲满等）：此前
    /// 调用方普遍 let _ 吞掉，丢包无任何可观测信号。
    udp_send_errors: u64,
}

impl WgStack {
    pub fn new(
        self_ip: Option<Ipv4Addr>,
        self_ip_v6: Option<Ipv6Addr>,
        mtu: usize,
    ) -> Self {
        let mut device = StackDevice {
            rx: VecDeque::new(),
            tx: Vec::new(),
            mtu,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = crate::random_u32() as u64
            | ((crate::random_u32() as u64) << 32);
        let mut iface =
            Interface::new(config, &mut device, SmolInstant::from_millis(0));
        // 点对点隧道：self 地址以 /0 挂载，使任意目的都视为
        // 链路直达（实际选 peer 由 allowed-ips 决定，见引擎）。
        iface.update_ip_addrs(|addrs| {
            if let Some(ip) = self_ip {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(ip), 0));
            }
            if let Some(ip) = self_ip_v6 {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(ip), 0));
            }
        });
        Self {
            iface,
            device,
            sockets: SocketSet::new(Vec::new()),
            tcp_conns: HashMap::new(),
            udp_conns: HashMap::new(),
            listen_sockets: Vec::new(),
            any_ip: false,
            scratch_ids: Vec::new(),
            scratch_buf: vec![0u8; 65535],
            next_accept_id: 1 << 40,
            next_local_port: 49152,
            start: Instant::now(),
            udp_send_errors: 0,
        }
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_millis(self.start.elapsed().as_millis() as i64)
    }

    fn alloc_port(&mut self) -> u16 {
        let port = self.next_local_port;
        self.next_local_port = if port >= 65535 { 49152 } else { port + 1 };
        port
    }

    pub fn connect_tcp(
        &mut self,
        id: u64,
        dst: IpAddr,
        dst_port: u16,
    ) -> Result<(), String> {
        // 重复 id 先 cancel 旧连接（TCP/UDP 同 id 亦然）：
        // 此前 insert 直接覆盖，旧 socket 泄漏在 SocketSet
        // 里继续收发、事件串话且占连接名额。
        self.cancel(id);
        if self.tcp_conns.len() + self.udp_conns.len() >= MAX_STACK_CONNS {
            return Err("wireguard 栈连接数达上限".into());
        }
        let socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER]),
            tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER]),
        );
        let handle = self.sockets.add(socket);
        let local_port = self.alloc_port();
        let remote = IpEndpoint::new(to_smol_ip(dst), dst_port);
        let result = self
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(self.iface.context(), remote, local_port);
        if let Err(e) = result {
            self.sockets.remove(handle);
            return Err(format!("wireguard TCP connect 发起失败：{e}"));
        }
        self.tcp_conns.insert(
            id,
            TcpConn {
                handle,
                connected: false,
                closed_emitted: false,
                pending_send: VecDeque::new(),
                close_write_when_drained: false,
                created: Instant::now(),
                dst,
            },
        );
        Ok(())
    }

    /// 在栈内监听 TCP 端口（入站连接以 >=2^40 的 id 上报
    /// TcpAccepted）。allow-peer-access 与 any_ip 转发用。
    #[doc(hidden)]
    pub fn listen_tcp(&mut self, port: u16) -> Result<(), String> {
        let socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER]),
            tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER]),
        );
        let handle = self.sockets.add(socket);
        self.sockets
            .get_mut::<tcp::Socket>(handle)
            .listen(port)
            .map_err(|e| format!("wireguard TCP listen 失败：{e}"))?;
        self.listen_sockets.push((handle, port));
        Ok(())
    }

    pub fn open_udp(
        &mut self,
        id: u64,
        dst: IpAddr,
        dst_port: u16,
    ) -> Result<(), String> {
        // 重复 id 先 cancel 旧连接，理由同 connect_tcp。
        self.cancel(id);
        if self.tcp_conns.len() + self.udp_conns.len() >= MAX_STACK_CONNS {
            return Err("wireguard 栈连接数达上限".into());
        }
        let socket = udp::Socket::new(
            // 每 UDP 连接缓冲 32KB*2（原 64KB*2）：数据报约
            // 1.5KB，32KB 可排队约 20 包，足够吸收突发。
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; 32],
                vec![0u8; 32 * 1024],
            ),
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; 32],
                vec![0u8; 32 * 1024],
            ),
        );
        let handle = self.sockets.add(socket);
        let local_port = self.alloc_port();
        let listen = IpListenEndpoint {
            addr: None,
            port: local_port,
        };
        if let Err(e) = self.sockets.get_mut::<udp::Socket>(handle).bind(listen)
        {
            self.sockets.remove(handle);
            return Err(format!("wireguard UDP bind 失败：{e}"));
        }
        self.udp_conns.insert(
            id,
            UdpConn {
                handle,
                dst,
                dst_port,
                local_port,
            },
        );
        Ok(())
    }

    pub fn send_tcp(&mut self, id: u64, data: &[u8]) {
        // pending_send 上限 512KB/连接：对端窗口长期关闭时
        // 无界排队是 jetsam 风险；超限 abort 该连接（poll
        // 交付 TcpClosed），而非丢字节破坏 TCP 流语义。
        const MAX_PENDING_SEND: usize = 512 * 1024;
        let over = match self.tcp_conns.get_mut(&id) {
            Some(conn) => {
                if conn.pending_send.len() + data.len()
                    > MAX_PENDING_SEND
                {
                    conn.pending_send.clear();
                    Some(conn.handle)
                } else {
                    conn.pending_send.extend(data.iter().copied());
                    None
                }
            }
            None => None,
        };
        if let Some(handle) = over {
            self.sockets.get_mut::<tcp::Socket>(handle).abort();
        }
    }

    pub fn close_write_tcp(&mut self, id: u64) {
        if let Some(conn) = self.tcp_conns.get_mut(&id) {
            conn.close_write_when_drained = true;
        }
    }

    pub fn cancel(&mut self, id: u64) {
        if let Some(conn) = self.tcp_conns.remove(&id) {
            self.sockets.get_mut::<tcp::Socket>(conn.handle).abort();
            self.sockets.remove(conn.handle);
        }
        if let Some(conn) = self.udp_conns.remove(&id) {
            self.sockets.remove(conn.handle);
        }
    }

    pub fn send_udp(&mut self, id: u64, data: &[u8]) -> Result<(), String> {
        let Some(conn) = self.udp_conns.get(&id) else {
            self.udp_send_errors += 1;
            return Err("wireguard UDP 会话不存在".into());
        };
        let remote = IpEndpoint::new(to_smol_ip(conn.dst), conn.dst_port);
        let handle = conn.handle;
        let result = self
            .sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(data, remote)
            .map_err(|e| format!("wireguard UDP 发送失败：{e}"));
        if result.is_err() {
            self.udp_send_errors += 1;
        }
        result
    }

    /// send_udp 失败累计计数（诊断/测试可观测）。
    pub fn udp_send_error_count(&self) -> u64 {
        self.udp_send_errors
    }

    /// 开启 any_ip 拦截：入站 SYN（任意目的）动态监听终结，
    /// TcpAccepted 携带目的 IP/端口供引擎转发（exit node）。
    pub fn set_any_ip(&mut self, enabled: bool) {
        self.any_ip = enabled;
        self.iface.set_any_ip(enabled);
    }

    pub fn input_packet(&mut self, packet: Vec<u8>) {
        if self.any_ip {
            if let Some(port) = tcp_syn_dst_port(&packet) {
                if !self
                    .listen_sockets
                    .iter()
                    .any(|(_, p)| *p == port)
                    && self.listen_sockets.len() < 32
                {
                    let _ = self.listen_tcp(port);
                }
            }
        }
        self.device.rx.push_back(packet);
    }

    pub fn tcp_dst(&self, id: u64) -> Option<IpAddr> {
        self.tcp_conns.get(&id).map(|c| c.dst)
    }

    /// 入站 UDP 是否为栈内出站 UDP 会话的回包（源与本地
    /// 端口同时对应）。allow-peer-access 本机交付拦截前
    /// 须先识别，避免截走出站会话（隧道内 DNS 等）回复。
    pub fn is_expected_udp_reply(
        &self,
        src: IpAddr,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        self.udp_conns.values().any(|conn| {
            conn.dst == src
                && conn.dst_port == src_port
                && conn.local_port == dst_port
        })
    }

    pub fn is_empty(&self) -> bool {
        self.tcp_conns.is_empty() && self.udp_conns.is_empty()
    }

    /// 距栈内下一定时器（重传/延迟 ACK/TIME-WAIT 等）
    /// 的时长；None 表示无定时器待触发。宿主据此自适应
    /// poll 间隔，空闲时不必固定高频 tick 耗电。
    pub fn poll_delay(&mut self) -> Option<Duration> {
        self.iface
            .poll_delay(self.now(), &self.sockets)
            .map(|d| Duration::from_millis(d.total_millis()))
    }

    /// 推进栈：返回 (待加密内层包, 事件)。
    pub fn poll(&mut self) -> (Vec<Vec<u8>>, Vec<StackEvent>) {
        let mut packets = Vec::new();
        let mut events = Vec::new();
        self.poll_into(&mut packets, &mut events);
        (packets, events)
    }

    /// poll 的缓冲复用版：packets/events 由调用方持有并
    /// 跨轮复用容量，稳态每轮 poll 零分配（事件/包本身
    /// 的 Vec 除外）。引擎热路径用此版。
    pub fn poll_into(
        &mut self,
        packets: &mut Vec<Vec<u8>>,
        events: &mut Vec<StackEvent>,
    ) {
        packets.clear();
        events.clear();
        // 先把 pending_send 灌入 socket 发送缓冲。
        let mut ids = std::mem::take(&mut self.scratch_ids);
        ids.clear();
        ids.extend(self.tcp_conns.keys().copied());
        for id in &ids {
            let (handle, had_pending) = {
                let conn = &self.tcp_conns[id];
                (conn.handle, !conn.pending_send.is_empty())
            };
            if had_pending {
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                if socket.can_send() {
                    let conn = self.tcp_conns.get_mut(id).unwrap();
                    // make_contiguous 零拷贝借出连续切片（此前
                    // 每轮 poll 把全部 pending collect 成新 Vec）。
                    let data = conn.pending_send.make_contiguous();
                    match socket.send_slice(data) {
                        Ok(sent) => {
                            conn.pending_send.drain(..sent);
                            if conn.pending_send.is_empty() {
                                events.push(StackEvent::TcpWritable { id: *id });
                            }
                        }
                        Err(_) => {}
                    }
                }
            }
            let conn = self.tcp_conns.get_mut(id).unwrap();
            if conn.close_write_when_drained && conn.pending_send.is_empty() {
                conn.close_write_when_drained = false;
                self.sockets.get_mut::<tcp::Socket>(handle).close();
            }
        }

        let now = self.now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);

        // listen accept：socket 离开 Listen 态即一条入站连接，
        // 移入 tcp_conns 并补一个新的 listen socket。
        let mut accepted: Vec<(SocketHandle, u16)> = Vec::new();
        self.listen_sockets.retain(|(handle, port)| {
            let socket = self.sockets.get_mut::<tcp::Socket>(*handle);
            if socket.state() != tcp::State::Listen && socket.is_active() {
                accepted.push((*handle, *port));
                false
            } else {
                true
            }
        });
        for (handle, port) in accepted {
            let id = self.next_accept_id;
            let local_dst = self
                .sockets
                .get_mut::<tcp::Socket>(handle)
                .local_endpoint()
                .map(|e| from_smol_ip(e.addr))
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            events.push(StackEvent::TcpAccepted {
                id,
                port,
                dst: local_dst,
            });
            self.next_accept_id += 1;
            let dst = self
                .sockets
                .get_mut::<tcp::Socket>(handle)
                .remote_endpoint()
                .map(|e| from_smol_ip(e.addr))
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            self.tcp_conns.insert(
                id,
                TcpConn {
                    handle,
                    connected: false,
                    closed_emitted: false,
                    pending_send: VecDeque::new(),
                    close_write_when_drained: false,
                    created: Instant::now(),
                    dst,
                },
            );
            let _ = self.listen_tcp(port);
        }

        // TCP 状态/数据收集。
        ids.clear();
        ids.extend(self.tcp_conns.keys().copied());
        let mut finished = Vec::new();
        for id in &ids {
            let Some(conn) = self.tcp_conns.get(id) else {
                continue;
            };
            let handle = conn.handle;
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            if !conn.connected
                && matches!(
                    socket.state(),
                    tcp::State::Established
                        | tcp::State::FinWait1
                        | tcp::State::FinWait2
                        | tcp::State::CloseWait
                )
            {
                self.tcp_conns.get_mut(id).unwrap().connected = true;
                events.push(StackEvent::TcpConnected { id: *id });
            }
            if socket.can_recv() {
                // 复用 scratch 缓冲，只为交付数据分配确切大小 Vec。
                let mut buf = std::mem::take(&mut self.scratch_buf);
                if let Ok(n) = socket.recv_slice(&mut buf[..32 * 1024]) {
                    if n > 0 {
                        events.push(StackEvent::TcpData {
                            id: *id,
                            data: buf[..n].to_vec(),
                        });
                    }
                }
                self.scratch_buf = buf;
            }
            let conn = &self.tcp_conns[id];
            let timed_out = !conn.connected
                && conn.created.elapsed() > Duration::from_secs(15);
            if timed_out {
                socket.abort();
            }
            if !socket.is_active() && !conn.closed_emitted {
                // 未连接成功即关闭也报 Closed，引擎据 connected
                // 状态转 Error（连接失败/超时）。
                finished.push(*id);
                events.push(StackEvent::TcpClosed { id: *id });
            }
        }
        for id in finished {
            if let Some(conn) = self.tcp_conns.remove(&id) {
                self.sockets.remove(conn.handle);
            }
        }

        // UDP 数据收集（只交付来自目标地址的包）。
        ids.clear();
        ids.extend(self.udp_conns.keys().copied());
        let mut buf = std::mem::take(&mut self.scratch_buf);
        for id in &ids {
            let (handle, dst, dst_port) = {
                let c = &self.udp_conns[id];
                (c.handle, c.dst, c.dst_port)
            };
            let socket = self.sockets.get_mut::<udp::Socket>(handle);
            while socket.can_recv() {
                match socket.recv_slice(&mut buf) {
                    Ok((n, meta)) => {
                        if from_smol_ip(meta.endpoint.addr) == dst
                            && meta.endpoint.port == dst_port
                        {
                            events.push(StackEvent::UdpData {
                                id: *id,
                                data: buf[..n].to_vec(),
                            });
                        }
                    }
                    Err(_) => break,
                }
            }
        }

        self.scratch_buf = buf;
        self.scratch_ids = ids;
        // 再 poll 一次把刚灌入/ACK 包吐出。
        let now = self.now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        packets.extend(self.device.tx.drain(..));
    }
}

/// 解析内层 IP 包的 TCP SYN 目的端口（any_ip 拦截用）。
pub fn tcp_syn_dst_port(packet: &[u8]) -> Option<u16> {
    if packet.is_empty() {
        return None;
    }
    let (header_len, proto) = match packet[0] >> 4 {
        4 if packet.len() >= 20 => {
            (((packet[0] & 0x0f) as usize) * 4, packet[9])
        }
        6 if packet.len() >= 40 => (40, packet[6]),
        _ => return None,
    };
    if proto != 6 || packet.len() < header_len + 14 {
        return None;
    }
    let flags = packet[header_len + 13];
    if flags & 0x02 == 0 || flags & 0x10 != 0 {
        return None; // 非 SYN 或 SYN-ACK
    }
    Some(u16::from_be_bytes([
        packet[header_len + 2],
        packet[header_len + 3],
    ]))
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

fn from_smol_ip(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => IpAddr::V4(v4),
        IpAddress::Ipv6(v6) => IpAddr::V6(v6),
    }
}

// MARK: - 引擎（UDP 传输 + 栈 + 定时器，单 tokio 任务）

pub enum WgCmd {
    /// 握手延迟探活：向首个有 endpoint 的 peer 发起
    /// 握手（已有会话则 rekey），response 到达经
    /// sink 上报 Connected，超时/无 endpoint 上报
    /// Error。conn_id 由 Swift 分配。
    ProbeHandshake { conn_id: u64 },
    ConnectTcp {
        conn_id: u64,
        target_host: String,
        target_port: u16,
    },
    OpenUdp {
        conn_id: u64,
        target_host: String,
        target_port: u16,
    },
    TcpData { conn_id: u64, data: Vec<u8> },
    TcpCloseWrite { conn_id: u64 },
    TcpCancel { conn_id: u64 },
    UdpData { conn_id: u64, data: Vec<u8> },
    UdpCancel { conn_id: u64 },
    InboundLocal {
        conn_id: u64,
        write: tokio::net::tcp::OwnedWriteHalf,
    },
    /// allow-peer-access 本机 UDP 交付回复：已合成内层
    /// IP 包，待经原 peer 会话加密发出（引擎内部事件，
    /// 经 inbound 通道回送）。
    InboundUdpReply {
        key: UdpPeerKey,
        packet: Vec<u8>,
    },
    /// 本机 UDP 交付 flow 结束（idle/错误/被淘汰）。
    InboundUdpClosed { key: UdpPeerKey, flow_id: u64 },
}

/// peer 的 UDP 传输面：直连已连接 socket，或经
/// underlying-proxy 前置的 UDP 中继（chain 的 channel 型
/// AsyncUdpSocket，socks5/ss/ssr）。中继发送须带目的
/// endpoint，回包带真实源地址（endpoint 漫游用）。
#[derive(Clone)]
enum PeerSocket {
    Direct(Arc<tokio::net::UdpSocket>),
    Relay(Arc<dyn quinn::AsyncUdpSocket>),
}

impl PeerSocket {
    async fn send(
        &self,
        msg: &[u8],
        dest: Option<SocketAddr>,
    ) -> std::io::Result<()> {
        match self {
            PeerSocket::Direct(socket) => {
                socket.send(msg).await.map(|_| ())
            }
            PeerSocket::Relay(socket) => {
                let destination = dest.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        "wireguard 中继发送缺少 peer endpoint 地址",
                    )
                })?;
                socket.try_send(&quinn::udp::Transmit {
                    destination,
                    ecn: None,
                    contents: msg,
                    segment_size: None,
                    src_ip: None,
                })
            }
        }
    }

    /// 收一包：直连不回报源地址（已连接 socket 只收
    /// endpoint 的包，漫游语义与既有一致）；中继回报
    /// 回包源地址供 endpoint 漫游更新。
    ///
    /// 缓冲形态：WG 数据报上限为握手 148B 或
    /// transport 头 16B + 内层包（栈 MTU <=1420）+
    /// tag 16B，2KiB 栈缓冲足够；对端以更大 MTU
    /// 发来的超限包截断后解密校验失败丢弃（内层包
    /// 本就超过栈 MTU、解密后也会被栈丢弃，结果
    /// 一致）。此前直连每包 vec![0u8; 65535] 分配并
    /// 清零 64KiB（本地基准约 1.24us/包）、中继
    /// vec![0u8; 8192]，现栈缓冲 + 精确长度拷贝
    /// （约 0.05us/包），每包省一次大分配与 memset。
    async fn recv(&self) -> Option<(Vec<u8>, Option<SocketAddr>)> {
        match self {
            PeerSocket::Direct(socket) => {
                let mut buf = [0u8; 2048];
                match socket.recv(&mut buf).await {
                    Ok(n) => Some((buf[..n].to_vec(), None)),
                    Err(_) => None,
                }
            }
            PeerSocket::Relay(socket) => {
                let mut buf = [0u8; 2048];
                let socket = socket.clone();
                let result = futures::future::poll_fn(|cx| {
                    let mut iov =
                        [std::io::IoSliceMut::new(&mut buf[..])];
                    let mut meta = [quinn::udp::RecvMeta {
                        addr: "0.0.0.0:0".parse().unwrap(),
                        len: 0,
                        stride: 0,
                        ecn: None,
                        dst_ip: None,
                    }];
                    match socket.poll_recv(cx, &mut iov, &mut meta) {
                        std::task::Poll::Ready(Ok(count))
                            if count > 0 =>
                        {
                            std::task::Poll::Ready(Ok((
                                meta[0].len,
                                meta[0].addr,
                            )))
                        }
                        std::task::Poll::Ready(Ok(_)) => {
                            std::task::Poll::Pending
                        }
                        std::task::Poll::Ready(Err(e)) => {
                            std::task::Poll::Ready(Err(e))
                        }
                        std::task::Poll::Pending => {
                            std::task::Poll::Pending
                        }
                    }
                })
                .await;
                match result {
                    Ok((n, src)) => Some((
                        buf[..n.min(buf.len())].to_vec(),
                        Some(src),
                    )),
                    Err(_) => None,
                }
            }
        }
    }
}

struct PeerEngine {
    crypto: PeerCrypto,
    allowed: Vec<IpNet>,
    endpoint_host: String,
    endpoint_port: u16,
    endpoint_addr: Option<SocketAddr>,
    socket: Option<PeerSocket>,
    /// 传输面建立失败是否已上报（防每包刷日志；成功后重置）。
    transport_error_reported: bool,
    keepalive: u64,
    /// 会话未建立时排队的内层包（上限 64，超限丢弃）。
    queued: VecDeque<Vec<u8>>,
    passive_keepalive_due: Option<Instant>,
}

struct PendingDns {
    conn_id: u64,
    target_host: String,
    target_port: u16,
    is_tcp: bool,
    deadline: Instant,
    query_id: u16,
}

const DNS_ID_BASE: u64 = u64::MAX - 1024;

pub struct WgEngine {
    cfg: NodeConfig,
    sink: EventSink,
    stack: WgStack,
    peers: Vec<PeerEngine>,
    tcp_connected: HashMap<u64, bool>,
    inbound_local: HashMap<u64, tokio::net::tcp::OwnedWriteHalf>,
    inbound_tx: Option<mpsc::Sender<WgCmd>>,
    dns_pending: HashMap<u64, PendingDns>,
    next_dns: u64,
    /// listen-port 服务端 socket（入站握手/漫游 endpoint）。
    listen_socket: Option<Arc<tokio::net::UdpSocket>>,
    /// 本机地址（构造时解析，避免每包 parse 配置字符串）。
    self_v4: Option<Ipv4Addr>,
    self_v6: Option<Ipv6Addr>,
    /// allow-peer-access 有效 passthrough 端口（TCP 监听
    /// 与 UDP 本机交付共用；未开启为空）。
    peer_ports: Vec<u16>,
    /// 本机 UDP 交付 flow 表（上限见 MAX_UDP_PEER_FLOWS）。
    udp_peer_flows: HashMap<UdpPeerKey, UdpPeerFlow>,
    next_udp_peer_id: u64,
    /// poll_into 复用缓冲（容量跨轮保留）。
    poll_packets: Vec<Vec<u8>>,
    poll_events: Vec<StackEvent>,
    /// 进行中的握手探活：conn_id -> (peer 下标, 截止)。
    probes: HashMap<u64, (usize, Instant)>,
}

impl WgEngine {
    pub fn new(cfg: NodeConfig, sink: EventSink) -> Result<Self, String> {
        validate_config(&cfg)?;
        let private = parse_key(&cfg.private_key).unwrap();
        let mtu = if cfg.mtu == 0 { 1280 } else { cfg.mtu as usize };
        let self_v4: Option<Ipv4Addr> = cfg.self_ip.parse().ok();
        let self_v6: Option<Ipv6Addr> = cfg.self_ip_v6.parse().ok();
        let mut stack = WgStack::new(self_v4, self_v6, mtu);
        // passthrough 端口 TCP/UDP 共用同一有效列表：
        // 配置为空时默认常用端口集（与既有 TCP 行为一致）。
        let peer_ports: Vec<u16> = if cfg.wg_allow_peer_access {
            if cfg.wg_peer_ports.is_empty() {
                vec![80, 443, 22, 8080]
            } else {
                cfg.wg_peer_ports.clone()
            }
        } else {
            Vec::new()
        };
        for port in &peer_ports {
            let _ = stack.listen_tcp(*port);
        }
        if cfg.wg_accept_incoming {
            // accept-incoming：任意目的 SYN 终结后交
            // Swift 按规则处理（见 poll_stack）。
            stack.set_any_ip(true);
        }
        let mut peers = Vec::new();
        for peer in &cfg.peers {
            let (host, port) = if peer.endpoint.is_empty() {
                (String::new(), 0)
            } else {
                parse_endpoint(&peer.endpoint)?
            };
            let client_id = if peer.client_id.is_empty() {
                None
            } else {
                let mut id = [0u8; 3];
                for i in 0..3 {
                    id[i] = u8::from_str_radix(
                        &peer.client_id[i * 2..i * 2 + 2],
                        16,
                    )
                    .unwrap_or(0);
                }
                Some(id)
            };
            peers.push(PeerEngine {
                crypto: PeerCrypto::new(
                    private,
                    parse_key(&peer.public_key).unwrap(),
                    if peer.preshared_key.is_empty() {
                        [0u8; 32]
                    } else {
                        parse_key(&peer.preshared_key).unwrap()
                    },
                    client_id,
                ),
                allowed: peer
                    .allowed_ips
                    .iter()
                    .filter_map(|n| IpNet::parse(n))
                    .collect(),
                endpoint_host: host,
                endpoint_port: port,
                endpoint_addr: None,
                socket: None,
                transport_error_reported: false,
                keepalive: peer.keepalive,
                queued: VecDeque::new(),
                passive_keepalive_due: None,
            });
        }
        Ok(Self {
            cfg,
            sink,
            stack,
            peers,
            tcp_connected: HashMap::new(),
            inbound_local: HashMap::new(),
            inbound_tx: None,
            dns_pending: HashMap::new(),
            next_dns: 0,
            listen_socket: None,
            self_v4,
            self_v6,
            peer_ports,
            udp_peer_flows: HashMap::new(),
            next_udp_peer_id: 1,
            poll_packets: Vec::new(),
            poll_events: Vec::new(),
            probes: HashMap::new(),
        })
    }

    /// 最长前缀选 peer：直接迭代 peers 的 allowed 表，
    /// 不再每包 clone 全部 allowed-ips 列表（热路径）。
    fn route_peer_idx(&self, dst: IpAddr) -> Option<usize> {
        let mut best: Option<(u8, usize)> = None;
        for (i, peer) in self.peers.iter().enumerate() {
            for net in &peer.allowed {
                if net.contains(dst)
                    && best.map(|(p, _)| net.prefix > p).unwrap_or(true)
                {
                    best = Some((net.prefix, i));
                }
            }
        }
        best.map(|(_, i)| i)
    }

    async fn ensure_socket(
        &mut self,
        peer_idx: usize,
    ) -> Result<PeerSocket, String> {
        if let Some(sock) = &self.peers[peer_idx].socket {
            return Ok(sock.clone());
        }
        let (host, port) = {
            let p = &self.peers[peer_idx];
            (p.endpoint_host.clone(), p.endpoint_port)
        };
        let addr =
            resolve_host(&host, port, self.cfg.prefer_ipv6).await?;
        // underlying-proxy：经前置 UDP 中继面发往 peer
        // endpoint（校验已拦截无中继面前置）；中继建立
        // 失败明确返回错误，不回退直连。
        // bind_ip 接口绑定语义在中继路径不适用（出口由
        // 前置决定；direct 前置的 bind_* 在 chain 内处理）。
        if let Some(underlying) = self.cfg.underlying.clone() {
            let relay = crate::chain::open_udp_relay_socket(
                &underlying,
                addr,
            )
            .await
            .map_err(|e| {
                format!(
                    "wireguard underlying-proxy UDP 中继建立失败（不静默直连）：{e}"
                )
            })?;
            let socket = PeerSocket::Relay(relay);
            self.peers[peer_idx].endpoint_addr = Some(addr);
            self.peers[peer_idx].socket = Some(socket.clone());
            self.peers[peer_idx].transport_error_reported = false;
            return Ok(socket);
        }
        // 出口接口绑定（CELLULAR 上一跳/interface=）：
        // 以接口源地址绑定 UDP socket；偏好语义绑定
        // 失败回退默认，必需语义失败即报错。
        let bind_ip: Option<IpAddr> =
            self.cfg.bind_ip.parse().ok();
        if self.cfg.bind_required && bind_ip.is_none() {
            return Err(
                "wireguard 必需出口接口不可用（无蜂窝接口地址），不回退直连"
                    .into(),
            );
        }
        let bind: SocketAddr = match bind_ip {
            Some(ip) if ip.is_ipv6() == addr.is_ipv6() => {
                SocketAddr::new(ip, 0)
            }
            _ if addr.is_ipv6() => "[::]:0".parse().unwrap(),
            _ => "0.0.0.0:0".parse().unwrap(),
        };
        let socket = match tokio::net::UdpSocket::bind(bind).await {
            Ok(socket) => socket,
            Err(e) if self.cfg.bind_fallback => {
                let fallback: SocketAddr = if addr.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                tokio::net::UdpSocket::bind(fallback)
                    .await
                    .map_err(|e2| {
                        format!("wireguard UDP socket 绑定失败：{e2}（接口绑定亦失败：{e}）")
                    })?
            }
            Err(e) => {
                return Err(format!(
                    "wireguard UDP socket 绑定失败：{e}"
                ));
            }
        };
        socket
            .connect(addr)
            .await
            .map_err(|e| format!("wireguard UDP connect 失败：{e}"))?;
        let socket = PeerSocket::Direct(Arc::new(socket));
        self.peers[peer_idx].endpoint_addr = Some(addr);
        self.peers[peer_idx].socket = Some(socket.clone());
        self.peers[peer_idx].transport_error_reported = false;
        Ok(socket)
    }

    async fn send_raw(&mut self, peer_idx: usize, msg: &[u8]) {
        // 服务端模式：经 listen socket 回发到漫游 endpoint。
        if self.peers[peer_idx].socket.is_none() {
            if let (Some(listen), Some(addr)) = (
                self.listen_socket.clone(),
                self.peers[peer_idx].endpoint_addr,
            ) {
                let _ = listen.send_to(msg, addr).await;
                return;
            }
            if self.peers[peer_idx].endpoint_host.is_empty() {
                return; // 尚不知 peer endpoint，无法主动发送
            }
        }
        match self.ensure_socket(peer_idx).await {
            Ok(socket) => {
                let dest = self.peers[peer_idx].endpoint_addr;
                let _ = socket.send(msg, dest).await;
            }
            Err(e) => {
                // 传输面建立失败（如 underlying 中继被拒）
                // 上报一次（conn_id 0 引擎级日志），不静默
                // 吞掉后只剩握手超时；成功建立后重置。
                if !self.peers[peer_idx].transport_error_reported {
                    self.peers[peer_idx].transport_error_reported =
                        true;
                    (self.sink)(0, Event::Error(e));
                }
            }
        }
    }

    async fn initiate_handshake(&mut self, peer_idx: usize) {
        if self.peers[peer_idx].endpoint_host.is_empty()
            && self.peers[peer_idx].endpoint_addr.is_none()
        {
            return; // 服务端模式等 peer 先握手
        }
        // 域名 endpoint 每次握手前重解析（地址变化可恢复）。
        if self.peers[peer_idx]
            .endpoint_host
            .parse::<IpAddr>()
            .is_err()
        {
            let (host, port) = {
                let p = &self.peers[peer_idx];
                (p.endpoint_host.clone(), p.endpoint_port)
            };
            if let Ok(addr) = resolve_host(
                &host,
                port,
                self.cfg.prefer_ipv6,
            )
            .await
            {
                if self.peers[peer_idx].endpoint_addr != Some(addr) {
                    self.peers[peer_idx].socket = None;
                    self.peers[peer_idx].endpoint_addr = None;
                }
            }
        }
        let msg = self.peers[peer_idx].crypto.create_initiation();
        self.send_raw(peer_idx, &msg).await;
    }

    /// 发送内层 IP 包：按 allowed-ips 选 peer 后发出。
    async fn send_ip_packet(&mut self, packet: Vec<u8>) {
        let Some(dst) = ip_packet_dst(&packet) else {
            return;
        };
        let Some(peer_idx) = self.route_peer_idx(dst) else {
            // 无 allowed-ips 路由：丢弃不直连（与 Surge 一致）。
            return;
        };
        self.send_packet_via_peer(peer_idx, packet).await;
    }

    /// 经指定 peer 发送内层 IP 包：加密或排队+握手。
    /// 本机 UDP 交付回复走此路径直回原 peer，不经路由
    /// 重选（另一 peer 的更具体 allowed-ips 不得劫走）。
    async fn send_packet_via_peer(
        &mut self,
        peer_idx: usize,
        packet: Vec<u8>,
    ) {
        if peer_idx >= self.peers.len() {
            return;
        }
        let peer = &mut self.peers[peer_idx];
        if peer.crypto.has_session() {
            match peer.crypto.encrypt_transport(&packet) {
                Ok(msg) => {
                    self.send_raw(peer_idx, &msg).await;
                    return;
                }
                Err(_) => {
                    // 会话过期/未确认：落入排队+握手。
                }
            }
        }
        if self.peers[peer_idx].queued.len() < 64 {
            self.peers[peer_idx].queued.push_back(packet);
        }
        if self.peers[peer_idx].crypto.pending_age_secs().is_none() {
            self.initiate_handshake(peer_idx).await;
        }
    }

    /// 入站内层包 allow-peer-access 本机 UDP 交付尝试：
    /// 目的为本机 self-ip 且端口在 passthrough 列表内时
    /// 转回环同端口服务。返回 true 表示已消费（转发或
    /// 丢弃），false 交 peer 间转发/smoltcp 栈。
    fn try_forward_udp_peer_access(
        &mut self,
        peer_idx: usize,
        packet: &[u8],
    ) -> bool {
        if !self.cfg.wg_allow_peer_access {
            return false;
        }
        // 出站 UDP 会话回包（dst=本机、元组与栈内连接
        // 对应）必须交栈交付，本机交付不得截走。
        if let UdpParse::Parsed(parsed) = parse_udp_packet(packet) {
            let is_self = self.self_v4.map(IpAddr::V4) == Some(parsed.dst)
                || self.self_v6.map(IpAddr::V6) == Some(parsed.dst);
            if is_self
                && self.stack.is_expected_udp_reply(
                    parsed.src,
                    parsed.src_port,
                    parsed.dst_port,
                )
            {
                return false;
            }
        }
        let decision = classify_udp_peer_access(
            packet,
            peer_idx,
            self.self_v4,
            self.self_v6,
            self.cfg.wg_allow_peer_access,
            &self.peer_ports,
        );
        let (key, target, payload) = match decision {
            UdpPeerDecision::NotConsumed => return false,
            UdpPeerDecision::Dropped => return true,
            UdpPeerDecision::Forward {
                key,
                target,
                payload,
            } => (key, target, payload),
        };
        let Some(event_tx) = self.inbound_tx.clone() else {
            return true;
        };
        // 已有 flow 直接入队；任务已死（Closed 丢失）则
        // 清表重建。payload 以 Option 取放、失败从错误
        // 回收，零 clone（与 tailscale UDP 转发同式）。
        let mut payload = Some(payload);
        for _ in 0..2 {
            if let Some(flow) = self.udp_peer_flows.get_mut(&key) {
                match flow.tx.try_send(payload.take().unwrap()) {
                    Ok(()) => {
                        flow.last_seen = Instant::now();
                        return true;
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        // 队列满丢包（UDP 语义），不阻塞引擎。
                        return true;
                    }
                    Err(mpsc::error::TrySendError::Closed(msg)) => {
                        payload = Some(msg);
                        self.udp_peer_flows.remove(&key);
                        continue;
                    }
                }
            }
            // 新 flow：达上限淘汰最久未用（drop 其发送端，
            // 任务退出），保证并发与内存封顶且新 flow 可建。
            if self.udp_peer_flows.len() >= MAX_UDP_PEER_FLOWS {
                if let Some(oldest) = self
                    .udp_peer_flows
                    .iter()
                    .min_by_key(|(_, flow)| flow.last_seen)
                    .map(|(key, _)| *key)
                {
                    self.udp_peer_flows.remove(&oldest);
                }
            }
            let (tx, rx) = mpsc::channel::<Vec<u8>>(MAX_UDP_PEER_QUEUE);
            let flow_id = self.next_udp_peer_id;
            self.next_udp_peer_id =
                self.next_udp_peer_id.wrapping_add(1).max(1);
            // 首包先入队再 spawn，任务起来即可发出。
            let _ = tx.try_send(payload.take().unwrap());
            self.udp_peer_flows.insert(
                key,
                UdpPeerFlow {
                    id: flow_id,
                    tx,
                    last_seen: Instant::now(),
                },
            );
            tokio::spawn(udp_peer_flow_task(
                key, flow_id, target, rx, event_tx,
            ));
            return true;
        }
        true
    }

    /// 本机 UDP 服务回复：更新 flow 活跃时间并经原 peer
    /// 会话加密发出。
    async fn handle_inbound_udp_reply(
        &mut self,
        key: UdpPeerKey,
        packet: Vec<u8>,
    ) {
        if let Some(flow) = self.udp_peer_flows.get_mut(&key) {
            flow.last_seen = Instant::now();
        }
        self.send_packet_via_peer(key.peer_idx, packet).await;
    }

    fn handle_inbound_udp_closed(
        &mut self,
        key: UdpPeerKey,
        flow_id: u64,
    ) {
        // 只清同一代 flow，避免误删已重建的同键 flow。
        if self
            .udp_peer_flows
            .get(&key)
            .map(|flow| flow.id == flow_id)
            .unwrap_or(false)
        {
            self.udp_peer_flows.remove(&key);
        }
    }

    async fn flush_queued(&mut self, peer_idx: usize) {
        loop {
            let packet = match self.peers[peer_idx].queued.pop_front() {
                Some(p) => p,
                None => break,
            };
            match self.peers[peer_idx].crypto.encrypt_transport(&packet) {
                Ok(msg) => self.send_raw(peer_idx, &msg).await,
                Err(_) => {
                    self.peers[peer_idx].queued.push_front(packet);
                    break;
                }
            }
        }
        // 无排队数据时发空包做 key confirmation（initiator）。
        if self.peers[peer_idx].crypto.is_initiator_session() {
            if let Ok(msg) =
                self.peers[peer_idx].crypto.encrypt_transport(&[])
            {
                self.send_raw(peer_idx, &msg).await;
            }
        }
    }

    async fn handle_datagram_from(
        &mut self,
        peer_idx: usize,
        data: &[u8],
        source: Option<SocketAddr>,
    ) {
        if data.is_empty() {
            return;
        }
        // client-id reserved 字节入站清零后再处理。
        let mut owned: Vec<u8>;
        let data: &[u8] = if data.len() >= 4 && data[1..4] != [0, 0, 0] {
            owned = data.to_vec();
            owned[1..4].fill(0);
            &owned
        } else {
            data
        };
        match data[0] {
            MSG_RESPONSE => {
                if self.peers[peer_idx].crypto.handle_response(data).is_ok() {
                    if let Some(addr) = source {
                        self.peers[peer_idx].endpoint_addr = Some(addr);
                    }
                    // 握手探活完成：上报 Connected。
                    let done: Vec<u64> = self.probes.iter()
                        .filter(|(_, (idx, _))| *idx == peer_idx)
                        .map(|(id, _)| *id)
                        .collect();
                    for id in done {
                        self.probes.remove(&id);
                        (self.sink)(id, Event::Connected);
                    }
                    self.flush_queued(peer_idx).await;
                }
            }
            MSG_INITIATION => {
                if let Ok(resp) =
                    self.peers[peer_idx].crypto.handle_initiation(data)
                {
                    if let Some(addr) = source {
                        self.peers[peer_idx].endpoint_addr = Some(addr);
                    }
                    self.send_raw(peer_idx, &resp).await;
                    self.flush_queued(peer_idx).await;
                }
            }
            MSG_COOKIE => {
                if self.peers[peer_idx].crypto.handle_cookie(data).is_ok() {
                    // 立即以 mac2 重发 initiation。
                    self.initiate_handshake(peer_idx).await;
                }
            }
            MSG_TRANSPORT => {
                if let Ok(packet) =
                    self.peers[peer_idx].crypto.decrypt_transport(data)
                {
                    if packet.is_empty() {
                        return; // keepalive
                    }
                    // 源地址须在该 peer allowed-ips 内。
                    if let Some(src) = ip_packet_src(&packet) {
                        if !self.peers[peer_idx]
                            .allowed
                            .iter()
                            .any(|n| n.contains(src))
                        {
                            return;
                        }
                    }
                    if let Some(addr) = source {
                        // endpoint 漫游：认证通过的 transport
                        // 更新 peer 当前 endpoint。
                        self.peers[peer_idx].endpoint_addr = Some(addr);
                    }
                    // allow-peer-access 本机 UDP 交付优先于
                    // 入栈（栈无 UDP 监听；出站 UDP 回包在
                    // try_forward 内识别后交栈）。
                    if self
                        .try_forward_udp_peer_access(peer_idx, &packet)
                    {
                        self.peers[peer_idx].passive_keepalive_due =
                            Some(
                                Instant::now()
                                    + Duration::from_secs(
                                        PASSIVE_KEEPALIVE_SECS,
                                    ),
                            );
                        return;
                    }
                    // 转发：目的非本机且路由到其它 peer 时
                    // peer 间转发（服务端/中继模式）。
                    if let Some(dst) = ip_packet_dst(&packet) {
                        let is_self = self.self_v4.map(IpAddr::V4)
                            == Some(dst)
                            || self.self_v6.map(IpAddr::V6)
                                == Some(dst);
                        if !is_self {
                            if let Some(next) =
                                self.route_peer_idx(dst)
                            {
                                if next != peer_idx {
                                    self.send_ip_packet(packet).await;
                                    return;
                                }
                            }
                        }
                    }
                    // 被动 keepalive：收到数据后 10s 内无发送则回空包。
                    self.peers[peer_idx].passive_keepalive_due =
                        Some(Instant::now() + Duration::from_secs(
                            PASSIVE_KEEPALIVE_SECS,
                        ));
                    self.stack.input_packet(packet);
                    self.poll_stack().await;
                }
            }
            _ => {}
        }
    }

    async fn poll_stack(&mut self) {
        let mut packets = std::mem::take(&mut self.poll_packets);
        let mut events = std::mem::take(&mut self.poll_events);
        self.stack.poll_into(&mut packets, &mut events);
        for packet in packets.drain(..) {
            self.send_ip_packet(packet).await;
        }
        for event in events.drain(..) {
            match event {
                StackEvent::TcpConnected { id } => {
                    self.tcp_connected.insert(id, true);
                    (self.sink)(id, Event::Connected);
                }
                StackEvent::TcpAccepted { id, port, dst } => {
                    // 入站裁决：
                    // - 目的为本机 self-ip 且 allow-peer-access
                    //   且端口在 passthrough 列表：转本机
                    //   同端口服务；
                    // - 目的非本机且 accept-incoming：交
                    //   Swift 按 [Rule] 处理（Event::Inbound）；
                    // - 其余关闭（不直连绕过规则/端口列表）。
                    let is_self = self.self_v4.map(IpAddr::V4)
                        == Some(dst)
                        || self.self_v6.map(IpAddr::V6)
                            == Some(dst);
                    if !is_self && self.cfg.wg_accept_incoming {
                        self.tcp_connected.insert(id, true);
                        (self.sink)(id, Event::Inbound {
                            dst: dst.to_string(),
                            port,
                        });
                        continue;
                    }
                    if !is_self
                        || !self.cfg.wg_allow_peer_access
                        || !self.peer_ports.contains(&port)
                    {
                        self.stack.cancel(id);
                        continue;
                    }
                    self.tcp_connected.insert(id, true);
                    // 入站转发到本机同端口服务。
                    if let Some(tx) = self.inbound_tx.clone() {
                        tokio::spawn(async move {
                            if let Ok(stream) = tokio::net::TcpStream::connect(
                                ("127.0.0.1", port),
                            )
                            .await
                            {
                                let (mut read, write) = stream.into_split();
                                let _ = tx
                                    .send(WgCmd::InboundLocal { conn_id: id, write })
                                    .await;
                                use tokio::io::AsyncReadExt;
                                let mut buf = vec![0u8; 32 * 1024];
                                loop {
                                    match read.read(&mut buf).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if tx
                                                .send(WgCmd::TcpData {
                                                    conn_id: id,
                                                    data: buf[..n].to_vec(),
                                                })
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                    }
                                }
                                let _ = tx
                                    .send(WgCmd::TcpCloseWrite { conn_id: id })
                                    .await;
                            }
                        });
                    }
                }
                StackEvent::TcpData { id, data } => {
                    if let Some(write) = self.inbound_local.get_mut(&id) {
                        use tokio::io::AsyncWriteExt;
                        let _ = write.write_all(&data).await;
                    } else {
                        (self.sink)(id, Event::Data(bytes::Bytes::from(data)));
                    }
                }
                StackEvent::TcpClosed { id } => {
                    self.inbound_local.remove(&id);
                    let was_connected =
                        self.tcp_connected.remove(&id).unwrap_or(false);
                    if was_connected {
                        (self.sink)(id, Event::Closed);
                    } else {
                        (self.sink)(
                            id,
                            Event::Error(
                                "wireguard TCP 连接失败或超时（检查 allowed-ips 路由、peer 转发/NAT 与握手）"
                                    .into(),
                            ),
                        );
                    }
                }
                StackEvent::TcpWritable { id } => {
                    (self.sink)(id, Event::Writable);
                }
                StackEvent::UdpData { id, data } => {
                    if id >= DNS_ID_BASE {
                        Box::pin(self.handle_dns_response(id, &data)).await;
                    } else {
                        (self.sink)(id, Event::UdpData(bytes::Bytes::from(data)));
                    }
                }
            }
        }
        self.poll_packets = packets;
        self.poll_events = events;
    }

    async fn start_connect(
        &mut self,
        conn_id: u64,
        target_host: String,
        target_port: u16,
        is_tcp: bool,
    ) {
        // 重复 conn_id 先 cancel 旧连接/旧 DNS 等待，
        // 避免旧状态与新连接串话（栈层 connect/open
        // 亦有同口径防御）。
        self.stack.cancel(conn_id);
        self.tcp_connected.remove(&conn_id);
        self.dns_pending
            .retain(|_, pending| pending.conn_id != conn_id);
        // IP 字面量直接连；域名优先隧道内 DNS。
        if let Ok(ip) = target_host.parse::<IpAddr>() {
            self.start_connect_ip(conn_id, ip, target_port, is_tcp)
                .await;
            return;
        }
        if let Some(dns_ip) = self
            .cfg
            .dns_servers
            .iter()
            .find_map(|d| d.parse::<IpAddr>().ok())
        {
            if self.route_peer_idx(dns_ip).is_none() {
                (self.sink)(
                    conn_id,
                    Event::Error(format!(
                        "wireguard dns-server {dns_ip} 不在任何 peer allowed-ips 内"
                    )),
                );
                return;
            }
            let dns_id = DNS_ID_BASE + self.next_dns;
            self.next_dns += 1;
            let query_id = (crate::random_u32() & 0xFFFF) as u16;
            // prefer-ipv6 且配了 v6 自身地址时隧道 DNS
            // 优先查 AAAA（无 v6 自身地址时查到 AAAA
            // 也无源地址可用，保持 A）。
            let qtype = if self.cfg.self_ip.is_empty()
                || (self.cfg.prefer_ipv6
                    && !self.cfg.self_ip_v6.is_empty())
            {
                28
            } else {
                1
            };
            let query = build_dns_query(query_id, &target_host, qtype);
            if let Err(e) = self.stack.open_udp(dns_id, dns_ip, 53) {
                (self.sink)(conn_id, Event::Error(e));
                return;
            }
            self.dns_pending.insert(
                dns_id,
                PendingDns {
                    conn_id,
                    target_host,
                    target_port,
                    is_tcp,
                    deadline: Instant::now() + Duration::from_secs(5),
                    query_id,
                },
            );
            let _ = self.stack.send_udp(dns_id, &query);
            self.poll_stack().await;
            return;
        }
        // 无 dns-server：本地解析（README 注明泄漏面）。
        match resolve_host(
            &target_host,
            target_port,
            self.cfg.prefer_ipv6,
        )
        .await
        {
            Ok(addr) => {
                self.start_connect_ip(conn_id, addr.ip(), target_port, is_tcp)
                    .await
            }
            Err(e) => (self.sink)(conn_id, Event::Error(e)),
        }
    }

    async fn start_connect_ip(
        &mut self,
        conn_id: u64,
        ip: IpAddr,
        port: u16,
        is_tcp: bool,
    ) {
        if self.route_peer_idx(ip).is_none() {
            (self.sink)(
                conn_id,
                Event::Error(format!(
                    "wireguard 目标 {ip} 不在任何 peer allowed-ips 内（不直连回退）"
                )),
            );
            return;
        }
        let result = if is_tcp {
            self.tcp_connected.insert(conn_id, false);
            self.stack.connect_tcp(conn_id, ip, port)
        } else {
            let r = self.stack.open_udp(conn_id, ip, port);
            if r.is_ok() {
                (self.sink)(conn_id, Event::Connected);
            }
            r
        };
        if let Err(e) = result {
            self.tcp_connected.remove(&conn_id);
            (self.sink)(conn_id, Event::Error(e));
            return;
        }
        self.poll_stack().await;
    }

    async fn handle_dns_response(&mut self, dns_id: u64, data: &[u8]) {
        let Some(pending) = self.dns_pending.remove(&dns_id) else {
            return;
        };
        self.stack.cancel(dns_id);
        match parse_dns_response(data, pending.query_id) {
            Some(ip) => {
                self.start_connect_ip(
                    pending.conn_id,
                    ip,
                    pending.target_port,
                    pending.is_tcp,
                )
                .await
            }
            None => {
                (self.sink)(
                    pending.conn_id,
                    Event::Error(format!(
                        "wireguard 隧道内 DNS 解析 {} 无结果",
                        pending.target_host
                    )),
                );
            }
        }
    }

    async fn tick(&mut self) {
        // 握手探活超时。
        let probe_now = Instant::now();
        let probe_expired: Vec<u64> = self.probes.iter()
            .filter(|(_, (_, deadline))| *deadline <= probe_now)
            .map(|(id, _)| *id)
            .collect();
        for id in probe_expired {
            self.probes.remove(&id);
            (self.sink)(id, Event::Error(
                "wireguard 握手探活超时（peer 无 response）".into(),
            ));
        }
        // 空闲会话过期静默清理：无活跃连接/排队包且
        // 未配 keepalive 时，会话满 REJECT_AFTER 后
        // 直接清除，不发日志/事件、不主动重握手刷
        // 流量；下次有流量时再握手。
        if self.stack.is_empty() {
            for peer in &mut self.peers {
                if peer.keepalive == 0
                    && peer.queued.is_empty()
                    && peer.crypto.session_age_secs()
                        .map(|age| age >= REJECT_AFTER_SECS)
                        .unwrap_or(false)
                {
                    peer.crypto.clear_session();
                    peer.passive_keepalive_due = None;
                }
            }
        }
        // DNS 超时。
        let now = Instant::now();
        let expired: Vec<u64> = self
            .dns_pending
            .iter()
            .filter(|(_, p)| p.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for dns_id in expired {
            if let Some(pending) = self.dns_pending.remove(&dns_id) {
                self.stack.cancel(dns_id);
                (self.sink)(
                    pending.conn_id,
                    Event::Error(format!(
                        "wireguard 隧道内 DNS 解析 {} 超时",
                        pending.target_host
                    )),
                );
            }
        }
        // 本机 UDP 交付 flow 兜底回收：任务 idle 自退并
        // 通知清表，此处防 Closed 事件因通道满丢失后残留。
        self.udp_peer_flows.retain(|_, flow| {
            flow.last_seen.elapsed()
                < UDP_PEER_IDLE + Duration::from_secs(30)
        });

        for idx in 0..self.peers.len() {
            let peer = &self.peers[idx];
            // 握手重试 / 放弃。
            if let Some(age) = peer.crypto.pending_age_secs() {
                let total = peer.crypto.pending_total_secs().unwrap_or(0);
                if total > HANDSHAKE_ATTEMPT_LIMIT_SECS {
                    self.peers[idx].crypto.clear_pending();
                    self.peers[idx].queued.clear();
                } else if age >= HANDSHAKE_RETRY_SECS {
                    self.initiate_handshake(idx).await;
                    continue;
                }
            }
            let has_session = self.peers[idx].crypto.has_session();
            let session_age = self.peers[idx].crypto.session_age_secs();
            // Rekey：initiator 会话满 120s 或消息数达限，且有
            // 流量需求（排队/keepalive/活跃连接）时发起。
            let need_rekey = has_session
                && self.peers[idx].crypto.is_initiator_session()
                && (session_age.unwrap_or(0) >= REKEY_AFTER_SECS
                    || self.peers[idx].crypto.send_counter()
                        >= REKEY_AFTER_MESSAGES)
                && (!self.stack.is_empty()
                    || self.peers[idx].keepalive > 0
                    || !self.peers[idx].queued.is_empty());
            if need_rekey
                && self.peers[idx].crypto.pending_age_secs().is_none()
            {
                self.initiate_handshake(idx).await;
                continue;
            }
            // persistent-keepalive。
            let keepalive = self.peers[idx].keepalive;
            if keepalive > 0 {
                let last_send = self.peers[idx].crypto.last_send;
                let due = last_send
                    .map(|t| t.elapsed().as_secs() >= keepalive)
                    .unwrap_or(true);
                if due {
                    if has_session {
                        if let Ok(msg) = self.peers[idx]
                            .crypto
                            .encrypt_transport(&[])
                        {
                            self.send_raw(idx, &msg).await;
                        }
                    } else if self.peers[idx]
                        .crypto
                        .pending_age_secs()
                        .is_none()
                    {
                        self.initiate_handshake(idx).await;
                    }
                    continue;
                }
            }
            // 被动 keepalive。
            if let Some(due) = self.peers[idx].passive_keepalive_due {
                if due <= now {
                    self.peers[idx].passive_keepalive_due = None;
                    let sent_recently = self.peers[idx]
                        .crypto
                        .last_send
                        .map(|t| {
                            t.elapsed().as_secs() < PASSIVE_KEEPALIVE_SECS
                        })
                        .unwrap_or(false);
                    if !sent_recently && has_session {
                        if let Ok(msg) = self.peers[idx]
                            .crypto
                            .encrypt_transport(&[])
                        {
                            self.send_raw(idx, &msg).await;
                        }
                    }
                }
            }
        }
        self.poll_stack().await;
    }

    /// 自适应 tick 间隔（见 wg_tick_interval 纯函数）：
    /// probe/DNS/排队包/握手 pending 时 250ms；仅栈
    /// 连接时按栈内下一定时器退避 [250ms, 1s]——此前
    /// 只要有任一已建立连接就固定 250ms 空转唤醒
    /// （4 次/秒，常驻连接下纯耗电），栈定时器
    /// （重传/TIME-WAIT 等）与秒级 keepalive/rekey/
    /// 被动 keepalive 均不被推迟到 1s 以上；仅会话/
    /// keepalive/listen/本机 UDP flow 时 1s；完全
    /// 空闲 2s。命令与入站包仍经 select 立即唤醒并
    /// 即时 poll_stack，不受 tick 间隔影响。
    fn tick_interval(&mut self) -> Duration {
        let urgent = !self.probes.is_empty()
            || !self.dns_pending.is_empty()
            || self.peers.iter().any(|peer| {
                !peer.queued.is_empty()
                    || peer.crypto.pending_age_secs().is_some()
            });
        let stack_nonempty = !self.stack.is_empty();
        let stack_poll_delay = if stack_nonempty && !urgent {
            self.stack.poll_delay()
        } else {
            None
        };
        let warm = self.listen_socket.is_some()
            || !self.udp_peer_flows.is_empty()
            || self.peers.iter().any(|peer| {
                peer.keepalive > 0 || peer.crypto.has_session()
            });
        wg_tick_interval(
            urgent,
            stack_nonempty,
            stack_poll_delay,
            warm,
        )
    }

    /// 引擎主循环：命令 + 各 peer UDP 接收 + 自适应 tick。
    pub async fn run(mut self, mut cmd_rx: mpsc::Receiver<WgCmd>) {
        let (inbound_tx, mut inbound_rx) = mpsc::channel::<WgCmd>(256);
        self.inbound_tx = Some(inbound_tx);
        // listen-port 服务端模式：绑定 UDP 监听入站握手。
        if self.cfg.wg_listen_port != 0 {
            let bind_v6: SocketAddr =
                format!("[::]:{}", self.cfg.wg_listen_port)
                    .parse()
                    .unwrap();
            match tokio::net::UdpSocket::bind(bind_v6).await {
                Ok(socket) => {
                    self.listen_socket = Some(Arc::new(socket));
                }
                Err(_) => {
                    let bind_v4: SocketAddr =
                        format!("0.0.0.0:{}", self.cfg.wg_listen_port)
                            .parse()
                            .unwrap();
                    match tokio::net::UdpSocket::bind(bind_v4).await {
                        Ok(socket) => {
                            self.listen_socket =
                                Some(Arc::new(socket));
                        }
                        Err(e) => {
                            // 服务端监听失败明确上报
                            // （conn_id 0 为引擎级事件，
                            // Swift 侧记日志），不静默
                            // 退化为纯客户端。
                            (self.sink)(0, Event::Error(format!(
                                "wireguard listen-port {} 绑定失败：{e}（服务端模式不可用）",
                                self.cfg.wg_listen_port
                            )));
                        }
                    }
                }
            }
        }
        // keepalive peer 预先握手（Surge Mac 暖机语义的近似：
        // 有 keepalive 即维持会话）。
        for idx in 0..self.peers.len() {
            if self.peers[idx].keepalive > 0 {
                self.initiate_handshake(idx).await;
            }
        }
        loop {
            let tick_after = self.tick_interval();
            // 收集各 peer socket 以便 select 接收。
            let sockets: Vec<Option<PeerSocket>> =
                self.peers.iter().map(|p| p.socket.clone()).collect();
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        None => return,
                        Some(WgCmd::ProbeHandshake { conn_id }) => {
                            // 首个有 endpoint 的 peer 探活；
                            // 服务端模式（无 endpoint）明确
                            // 报错，不假装延迟为 0。
                            match self.peers.iter().position(|peer| {
                                !peer.endpoint_host.is_empty()
                            }) {
                                Some(idx) => {
                                    self.probes.insert(
                                        conn_id,
                                        (idx, Instant::now()
                                            + Duration::from_secs(10)),
                                    );
                                    self.initiate_handshake(idx)
                                        .await;
                                }
                                None => {
                                    (self.sink)(conn_id,
                                        Event::Error(
                                            "wireguard 无 endpoint peer（服务端模式），无法握手探活"
                                                .into()));
                                }
                            }
                        }
                        Some(WgCmd::ConnectTcp { conn_id, target_host, target_port }) => {
                            self.start_connect(conn_id, target_host, target_port, true).await;
                        }
                        Some(WgCmd::OpenUdp { conn_id, target_host, target_port }) => {
                            self.start_connect(conn_id, target_host, target_port, false).await;
                        }
                        Some(WgCmd::TcpData { conn_id, data }) => {
                            self.stack.send_tcp(conn_id, &data);
                            self.poll_stack().await;
                        }
                        Some(WgCmd::TcpCloseWrite { conn_id }) => {
                            self.stack.close_write_tcp(conn_id);
                            self.poll_stack().await;
                        }
                        Some(WgCmd::TcpCancel { conn_id }) => {
                            self.probes.remove(&conn_id);
                            self.stack.cancel(conn_id);
                            self.tcp_connected.remove(&conn_id);
                            self.poll_stack().await;
                        }
                        Some(WgCmd::UdpData { conn_id, data }) => {
                            match self.stack.send_udp(conn_id, &data) {
                                Ok(()) => self.poll_stack().await,
                                Err(e) if e.contains("不存在") => {
                                    // 会话已不存在：上报让上层
                                    // 清理，而非静默吞掉。
                                    (self.sink)(
                                        conn_id,
                                        Event::Error(e),
                                    );
                                }
                                // 缓冲满等单包失败：丢包并已
                                // 在栈层计数（udp_send_errors），
                                // 不终止 UDP 会话。
                                Err(_) => {}
                            }
                        }
                        Some(WgCmd::UdpCancel { conn_id }) => {
                            self.stack.cancel(conn_id);
                        }
                        Some(WgCmd::InboundLocal { conn_id, write }) => {
                            self.inbound_local.insert(conn_id, write);
                        }
                        // 本机 UDP 交付事件只经 inbound 通道
                        // 回送；外部命令通道收到同样处理。
                        Some(WgCmd::InboundUdpReply { key, packet }) => {
                            self.handle_inbound_udp_reply(key, packet)
                                .await;
                        }
                        Some(WgCmd::InboundUdpClosed { key, flow_id }) => {
                            self.handle_inbound_udp_closed(key, flow_id);
                        }
                    }
                }
                cmd = inbound_rx.recv() => {
                    match cmd {
                        Some(WgCmd::InboundLocal { conn_id, write }) => {
                            self.inbound_local.insert(conn_id, write);
                        }
                        Some(WgCmd::TcpData { conn_id, data }) => {
                            self.stack.send_tcp(conn_id, &data);
                            self.poll_stack().await;
                        }
                        Some(WgCmd::TcpCloseWrite { conn_id }) => {
                            self.stack.close_write_tcp(conn_id);
                            self.poll_stack().await;
                        }
                        Some(WgCmd::InboundUdpReply { key, packet }) => {
                            self.handle_inbound_udp_reply(key, packet)
                                .await;
                        }
                        Some(WgCmd::InboundUdpClosed { key, flow_id }) => {
                            self.handle_inbound_udp_closed(key, flow_id);
                        }
                        _ => {}
                    }
                }
                _ = tokio::time::sleep(tick_after) => {
                    self.tick().await;
                }
                received = recv_any(sockets) => {
                    if let Some((peer_idx, data, source)) = received {
                        // 中继回包带源地址：endpoint 漫游
                        // 更新（直连已连接 socket 为 None）。
                        self.handle_datagram_from(
                            peer_idx,
                            &data,
                            source,
                        )
                        .await;
                    }
                }
                listened = recv_listen(self.listen_socket.clone()) => {
                    if let Some((data, source)) = listened {
                        self.handle_listen_datagram(&data, source).await;
                    }
                }
            }
        }
    }
}

impl WgEngine {
    /// listen socket 入站分发：initiation 逐 peer 试解密
    /// （静态公钥匹配者成功）；transport 按 receiver index；
    /// response/cookie 逐 peer 试处理。
    async fn handle_listen_datagram(
        &mut self,
        data: &[u8],
        source: SocketAddr,
    ) {
        if data.is_empty() {
            return;
        }
        match data[0] {
            MSG_TRANSPORT if data.len() >= 8 => {
                let receiver =
                    u32::from_le_bytes(data[4..8].try_into().unwrap());
                for idx in 0..self.peers.len() {
                    if self.peers[idx]
                        .crypto
                        .session_indices()
                        .contains(&receiver)
                    {
                        self.handle_datagram_from(idx, data, Some(source))
                            .await;
                        return;
                    }
                }
            }
            MSG_INITIATION | MSG_RESPONSE | MSG_COOKIE => {
                for idx in 0..self.peers.len() {
                    // 以 endpoint 已知 peer 优先尝试顺序不重要：
                    // 密码学校验失败即跳过（不产生副作用，
                    // handle_initiation 失败在状态变更前返回，
                    // 时间戳重放检查在静态公钥匹配后）。
                    let before = self.peers[idx].crypto.has_session();
                    self.handle_datagram_from(idx, data, Some(source))
                        .await;
                    if self.peers[idx].endpoint_addr == Some(source)
                        && (self.peers[idx].crypto.has_session() || before)
                    {
                        return;
                    }
                }
            }
            _ => {}
        }
    }
}

// MARK: - allow-peer-access 本机 UDP 交付
//
// 数据路径：peer 发来内层 IP 包，解密后若为 UDP、目的为
// 本机 self-ip 且端口在 wg-peer-passthrough-ports 有效
// 列表内，则不进 smoltcp 栈（出站 UDP 会话回包除外，
// 见 try_forward_udp_peer_access），而是按
// (peer, src, src_port, dst, dst_port) 建真实 UDP socket
// connect 到回环同端口服务转发 payload；回复合成为内层
// IP/UDP 包（src=self-ip:同端口、dst=原 peer 地址），经
// 原 peer 会话加密回去。本机服务看到的源为回环临时
// 端口（与入站 TCP 转发一致，不透传 peer 地址）。
//
// 内存/并发上限（iOS 隧道扩展 ~50MB 预算，与 tailscale
// 入站 UDP 转发同式）：
// - flow 数 <= MAX_UDP_PEER_FLOWS，满时淘汰最久未用；
// - 每 flow 出站队列 MAX_UDP_PEER_QUEUE 包，满则丢包；
// - 单包 payload <= MAX_UDP_PEER_PAYLOAD，超限丢弃、不做
//   IP 分片/重组（分片入站包同样丢弃）；
// - flow idle UDP_PEER_IDLE 后回收 socket 与任务；
// - 回复经引擎 inbound 通道 try_send，满则丢包。
// 最坏驻留约 128 * (队列 16*2KiB + 接收缓冲 2KiB) ≈ 4.3MB。

const MAX_UDP_PEER_FLOWS: usize = 128;
const MAX_UDP_PEER_QUEUE: usize = 16;
const MAX_UDP_PEER_PAYLOAD: usize = 2048;
const UDP_PEER_IDLE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpPeerKey {
    peer_idx: usize,
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
}

struct UdpPeerFlow {
    id: u64,
    tx: mpsc::Sender<Vec<u8>>,
    last_seen: Instant,
}

enum UdpPeerDecision {
    /// 不属本机交付（TCP/ICMP/目的非本机等），交回
    /// peer 间转发或 smoltcp 栈处理。
    NotConsumed,
    /// 属本机交付范围但包无效/超限/端口未开放/地址被禁：
    /// 丢弃，不交栈。
    Dropped,
    Forward {
        key: UdpPeerKey,
        target: SocketAddr,
        payload: Vec<u8>,
    },
}

struct ParsedUdp<'a> {
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
    payload: &'a [u8],
}

enum UdpParse<'a> {
    NotUdp,
    Invalid,
    Parsed(ParsedUdp<'a>),
}

/// 解析内层 IP/UDP 包：校验长度字段、端口、UDP checksum
/// （v4 零 checksum 放行、v6 必须有效）；IPv4 分片与
/// IPv6 扩展头不处理（分片判 Invalid，扩展头判 NotUdp
/// 交栈）。payload 借用原包，分类阶段零拷贝。
/// （与 tailscale.rs 同名实现各自独立，避免跨模块耦合
/// 入站转发细节；ip_packet_dst/src 亦为两处各一份。）
fn parse_udp_packet(packet: &[u8]) -> UdpParse<'_> {
    if packet.is_empty() {
        return UdpParse::NotUdp;
    }
    let (src, dst, udp): (IpAddr, IpAddr, &[u8]) = match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                return UdpParse::NotUdp;
            }
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl {
                return UdpParse::NotUdp;
            }
            if packet[9] != 17 {
                return UdpParse::NotUdp;
            }
            let total_len =
                u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total_len < ihl + 8 || total_len > packet.len() {
                return UdpParse::Invalid;
            }
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if frag & 0x3fff != 0 {
                // MF 置位或片偏移非零：不重组。
                return UdpParse::Invalid;
            }
            (
                IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                &packet[ihl..total_len],
            )
        }
        6 => {
            if packet.len() < 40 {
                return UdpParse::NotUdp;
            }
            if packet[6] != 17 {
                return UdpParse::NotUdp;
            }
            let payload_len =
                u16::from_be_bytes([packet[4], packet[5]]) as usize;
            if payload_len < 8 || 40 + payload_len > packet.len() {
                return UdpParse::Invalid;
            }
            let mut src_octets = [0u8; 16];
            src_octets.copy_from_slice(&packet[8..24]);
            let mut dst_octets = [0u8; 16];
            dst_octets.copy_from_slice(&packet[24..40]);
            (
                IpAddr::V6(Ipv6Addr::from(src_octets)),
                IpAddr::V6(Ipv6Addr::from(dst_octets)),
                &packet[40..40 + payload_len],
            )
        }
        _ => return UdpParse::NotUdp,
    };
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if src_port == 0 || dst_port == 0 || udp_len < 8 || udp_len > udp.len()
    {
        return UdpParse::Invalid;
    }
    let segment = &udp[..udp_len];
    let checksum = u16::from_be_bytes([udp[6], udp[7]]);
    if checksum == 0 {
        if dst.is_ipv6() {
            return UdpParse::Invalid;
        }
    } else if udp_checksum(src, dst, segment) != 0 {
        return UdpParse::Invalid;
    }
    UdpParse::Parsed(ParsedUdp {
        src,
        src_port,
        dst,
        dst_port,
        payload: &segment[8..],
    })
}

fn checksum_add(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    sum
}

fn checksum_finish(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// UDP checksum（含伪头）；segment 的 checksum 字段按原样
/// 计入：校验时结果应为 0，生成时先置零再算。
fn udp_checksum(src: IpAddr, dst: IpAddr, segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            sum = checksum_add(sum, &src.octets());
            sum = checksum_add(sum, &dst.octets());
            sum += 17;
            sum += segment.len() as u32;
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            sum = checksum_add(sum, &src.octets());
            sum = checksum_add(sum, &dst.octets());
            sum += segment.len() as u32;
            sum += 17;
        }
        _ => return 0,
    }
    checksum_finish(checksum_add(sum, segment))
}

/// 合成内层 IP/UDP 回复包（src/dst 已按回复方向传入）。
fn build_udp_ip_packet(
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let ip_header_len = if src.is_ipv4() { 20 } else { 40 };
    let mut packet = vec![0u8; ip_header_len + udp_len];
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(
                &((20 + udp_len) as u16).to_be_bytes(),
            );
            packet[8] = 64; // TTL
            packet[9] = 17;
            packet[12..16].copy_from_slice(&src.octets());
            packet[16..20].copy_from_slice(&dst.octets());
            let header_checksum =
                checksum_finish(checksum_add(0, &packet[..20]));
            packet[10..12]
                .copy_from_slice(&header_checksum.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            packet[0] = 0x60;
            packet[4..6]
                .copy_from_slice(&(udp_len as u16).to_be_bytes());
            packet[6] = 17;
            packet[7] = 64; // hop limit
            packet[8..24].copy_from_slice(&src.octets());
            packet[24..40].copy_from_slice(&dst.octets());
        }
        _ => return Vec::new(),
    }
    let udp = &mut packet[ip_header_len..];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let mut checksum = udp_checksum(src, dst, &packet[ip_header_len..]);
    if checksum == 0 {
        // v4 零表示未计算、v6 零非法：线格式用 0xffff 代替。
        checksum = 0xffff;
    }
    packet[ip_header_len + 6..ip_header_len + 8]
        .copy_from_slice(&checksum.to_be_bytes());
    packet
}

/// 回环/广播/组播/未指定地址：入站 UDP 的目的或源出现
/// 即丢弃（目的为回环等于绕过 passthrough 端口列表直摸
/// 本机服务；广播/组播不做本机交付）。
fn is_blocked_udp_addr(ip: IpAddr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
}

/// allow-peer-access 本机 UDP 交付分类：目的为本机
/// self-ip 且端口在 passthrough 有效列表内时转回环
/// 同端口。未开启或目的非本机交回转发/栈；开启时
/// 回环/广播/组播目的、伪造源（回环/广播/组播/未指定/
/// 冒充本机）与未开放端口直接丢弃，不交栈。出站 UDP
/// 回包的识别在引擎层先于本分类完成。
fn classify_udp_peer_access(
    packet: &[u8],
    peer_idx: usize,
    self_v4: Option<Ipv4Addr>,
    self_v6: Option<Ipv6Addr>,
    allow_peer_access: bool,
    peer_ports: &[u16],
) -> UdpPeerDecision {
    if !allow_peer_access {
        return UdpPeerDecision::NotConsumed;
    }
    let is_self = |ip: IpAddr| {
        self_v4.map(IpAddr::V4) == Some(ip)
            || self_v6.map(IpAddr::V6) == Some(ip)
    };
    let parsed = match parse_udp_packet(packet) {
        UdpParse::NotUdp => return UdpPeerDecision::NotConsumed,
        UdpParse::Invalid => {
            // 无效 UDP（分片/checksum/长度）：目的为本机
            // 或被禁地址时截断丢弃，其余交转发/栈裁决。
            return match ip_packet_dst(packet) {
                Some(dst) if is_self(dst) || is_blocked_udp_addr(dst) => {
                    UdpPeerDecision::Dropped
                }
                _ => UdpPeerDecision::NotConsumed,
            };
        }
        UdpParse::Parsed(parsed) => parsed,
    };
    if !is_self(parsed.dst) {
        if is_blocked_udp_addr(parsed.dst) {
            return UdpPeerDecision::Dropped;
        }
        return UdpPeerDecision::NotConsumed;
    }
    if is_blocked_udp_addr(parsed.src) || is_self(parsed.src) {
        return UdpPeerDecision::Dropped;
    }
    if !peer_ports.contains(&parsed.dst_port) {
        // 端口未在 passthrough 列表开放：丢弃（出站回包
        // 已在引擎层识别交栈，不受此影响）。
        return UdpPeerDecision::Dropped;
    }
    if parsed.payload.len() > MAX_UDP_PEER_PAYLOAD {
        return UdpPeerDecision::Dropped;
    }
    let local: IpAddr = if parsed.dst.is_ipv6() {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };
    UdpPeerDecision::Forward {
        key: UdpPeerKey {
            peer_idx,
            src: parsed.src,
            src_port: parsed.src_port,
            dst: parsed.dst,
            dst_port: parsed.dst_port,
        },
        target: SocketAddr::new(local, parsed.dst_port),
        payload: parsed.payload.to_vec(),
    }
}

/// 单个本机 UDP 交付 flow 任务：真实 socket connect 到
/// 回环同端口服务，双向转发；idle 超时/错误/引擎回收
/// （rx 关闭）时退出并通知引擎清表。回复 try_send 进
/// 引擎 inbound 通道，满则丢包不阻塞 flow 任务。
async fn udp_peer_flow_task(
    key: UdpPeerKey,
    flow_id: u64,
    target: SocketAddr,
    mut rx: mpsc::Receiver<Vec<u8>>,
    event_tx: mpsc::Sender<WgCmd>,
) {
    let bind: SocketAddr = if target.is_ipv6() {
        "[::1]:0".parse().unwrap()
    } else {
        "127.0.0.1:0".parse().unwrap()
    };
    let socket = match tokio::net::UdpSocket::bind(bind).await {
        Ok(socket) => socket,
        Err(_) => {
            let _ = event_tx.try_send(WgCmd::InboundUdpClosed {
                key,
                flow_id,
            });
            return;
        }
    };
    if socket.connect(target).await.is_err() {
        let _ = event_tx.try_send(WgCmd::InboundUdpClosed {
            key,
            flow_id,
        });
        return;
    }
    let mut buf = vec![0u8; MAX_UDP_PEER_PAYLOAD + 1];
    let mut last_activity = Instant::now();
    loop {
        let idle_left =
            UDP_PEER_IDLE.saturating_sub(last_activity.elapsed());
        if idle_left.is_zero() {
            break;
        }
        tokio::select! {
            payload = rx.recv() => {
                match payload {
                    Some(payload) => {
                        last_activity = Instant::now();
                        if socket.send(&payload).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            recv = socket.recv(&mut buf) => {
                match recv {
                    Ok(n) if n <= MAX_UDP_PEER_PAYLOAD => {
                        last_activity = Instant::now();
                        let packet = build_udp_ip_packet(
                            key.dst,
                            key.dst_port,
                            key.src,
                            key.src_port,
                            &buf[..n],
                        );
                        if !packet.is_empty() {
                            let _ = event_tx.try_send(
                                WgCmd::InboundUdpReply { key, packet },
                            );
                        }
                    }
                    // 超限回复截断即丢弃（不转发残包）；错误
                    // （如 ICMP port unreachable）结束 flow，
                    // 下一包重建。
                    Ok(_) => {
                        last_activity = Instant::now();
                    }
                    Err(_) => break,
                }
            }
            _ = tokio::time::sleep(idle_left) => break,
        }
    }
    let _ = event_tx.try_send(WgCmd::InboundUdpClosed { key, flow_id });
}

async fn recv_listen(
    socket: Option<Arc<tokio::net::UdpSocket>>,
) -> Option<(Vec<u8>, SocketAddr)> {
    let Some(socket) = socket else {
        std::future::pending::<()>().await;
        return None;
    };
    // 同 PeerSocket::recv：WG 数据报 <=2KiB，栈缓冲
    // 免每包 64KiB 分配+清零；超限截断后解密失败丢弃。
    let mut buf = [0u8; 2048];
    match socket.recv_from(&mut buf).await {
        Ok((n, source)) => Some((buf[..n].to_vec(), source)),
        Err(_) => None,
    }
}

async fn recv_any(
    sockets: Vec<Option<PeerSocket>>,
) -> Option<(usize, Vec<u8>, Option<SocketAddr>)> {
    // 单 peer 快路径（绝大多数配置）：直接 await，
    // 免每轮 select 重建 Vec + Box::pin +
    // select_all 的分配与轮询开销（主循环每包/每
    // 命令/每 tick 都重建本 future）。
    let present = sockets.iter().filter(|s| s.is_some()).count();
    if present == 1 {
        let (idx, socket) = sockets
            .into_iter()
            .enumerate()
            .find_map(|(idx, s)| s.map(|s| (idx, s)))
            .unwrap();
        return socket
            .recv()
            .await
            .map(|(data, source)| (idx, data, source));
    }
    let mut futs = Vec::new();
    for (idx, socket) in sockets.into_iter().enumerate() {
        if let Some(socket) = socket {
            futs.push(Box::pin(async move {
                socket
                    .recv()
                    .await
                    .map(|(data, source)| (idx, data, source))
            })
                as std::pin::Pin<
                    Box<
                        dyn std::future::Future<
                                Output = Option<(
                                    usize,
                                    Vec<u8>,
                                    Option<SocketAddr>,
                                )>,
                            > + Send,
                    >,
                >);
        }
    }
    if futs.is_empty() {
        // 无 socket 时挂起，靠 cmd/tick 唤醒（select 其余分支）。
        std::future::pending::<()>().await;
        return None;
    }
    let (result, _, _) = futures::future::select_all(futs).await;
    result
}

/// WG tick 间隔纯决策（WgEngine::tick_interval 的
/// 分类输入）：urgent（probe/DNS/排队/握手 pending）
/// 恒 250ms 与旧行为一致；仅栈连接时按栈定时器
/// 钳制 [250ms, 1s]（不短于旧固定值、不长于秒级
/// keepalive/rekey 粒度）；warm 1s；完全空闲 2s。
fn wg_tick_interval(
    urgent: bool,
    stack_nonempty: bool,
    stack_poll_delay: Option<Duration>,
    warm: bool,
) -> Duration {
    if urgent {
        return Duration::from_millis(250);
    }
    if stack_nonempty {
        return stack_poll_delay
            .unwrap_or(Duration::from_secs(1))
            .clamp(
                Duration::from_millis(250),
                Duration::from_secs(1),
            );
    }
    if warm {
        Duration::from_secs(1)
    } else {
        Duration::from_secs(2)
    }
}

/// 地址族偏好选址：prefer_ipv6 时取首个 IPv6 结果，
/// 无 IPv6 结果回退首个（偏好语义不硬失败）；否则
/// 保持解析器顺序首个（与 prefer-ipv6 关闭时一致）。
fn pick_addr(addrs: &[SocketAddr], prefer_ipv6: bool) -> SocketAddr {
    if prefer_ipv6 {
        if let Some(addr) = addrs.iter().find(|a| a.is_ipv6()) {
            return *addr;
        }
    }
    addrs[0]
}

async fn resolve_host(
    host: &str,
    port: u16,
    prefer_ipv6: bool,
) -> Result<SocketAddr, String> {
    let addrs = crate::dns_cache::lookup(host, port).await?;
    Ok(pick_addr(&addrs, prefer_ipv6))
}

fn ip_packet_dst(packet: &[u8]) -> Option<IpAddr> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        ))),
        6 if packet.len() >= 40 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&packet[24..40]);
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn ip_packet_src(packet: &[u8]) -> Option<IpAddr> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        ))),
        6 if packet.len() >= 40 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&packet[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

// MARK: - 隧道内 DNS（A/AAAA 查询与应答解析）

pub fn build_dns_query(id: u16, host: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // RD
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in host.trim_end_matches('.').split('.') {
        out.push(label.len().min(63) as u8);
        out.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out
}

pub fn parse_dns_response(data: &[u8], expect_id: u16) -> Option<IpAddr> {
    if data.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([data[0], data[1]]) != expect_id {
        return None;
    }
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut pos = 12;
    let skip_name = |data: &[u8], mut pos: usize| -> Option<usize> {
        loop {
            let len = *data.get(pos)? as usize;
            if len == 0 {
                return Some(pos + 1);
            }
            if len & 0xC0 == 0xC0 {
                return Some(pos + 2);
            }
            pos += 1 + len;
            if pos > data.len() {
                return None;
            }
        }
    };
    for _ in 0..qd {
        pos = skip_name(data, pos)? + 4;
    }
    for _ in 0..an {
        pos = skip_name(data, pos)?;
        if pos + 10 > data.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        let rdata = pos + 10;
        if rdata + rdlen > data.len() {
            return None;
        }
        match (rtype, rdlen) {
            (1, 4) => {
                return Some(IpAddr::V4(Ipv4Addr::new(
                    data[rdata],
                    data[rdata + 1],
                    data[rdata + 2],
                    data[rdata + 3],
                )))
            }
            (28, 16) => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&data[rdata..rdata + 16]);
                return Some(IpAddr::V6(Ipv6Addr::from(bytes)));
            }
            _ => {}
        }
        pos = rdata + rdlen;
    }
    None
}

#[cfg(test)]
mod server_tests {
    use super::*;
    use crate::config::WgPeerConfig;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// 内存通道确定性版：双 peer 握手 + 服务端解密 A 包、
    /// allowed-ips 路由选 B、再加密转发给 B，全程无 socket、
    /// 无时序依赖，CI 必跑。
    #[test]
    fn in_memory_handshake_and_peer_forwarding() {
        let server_private = random_key();
        let server_public = public_from_private(&server_private);
        let a_private = random_key();
        let a_public = public_from_private(&a_private);
        let b_private = random_key();
        let b_public = public_from_private(&b_private);

        // 服务端两侧 responder 会话 + A/B initiator。
        let mut server_a =
            PeerCrypto::new(server_private, a_public, [0u8; 32], None);
        let mut server_b =
            PeerCrypto::new(server_private, b_public, [0u8; 32], None);
        let mut a =
            PeerCrypto::new(a_private, server_public, [0u8; 32], None);
        let mut b =
            PeerCrypto::new(b_private, server_public, [0u8; 32], None);

        let resp = server_a.handle_initiation(&a.create_initiation())
            .expect("server handles A initiation");
        a.handle_response(&resp).expect("A handles response");
        let resp = server_b.handle_initiation(&b.create_initiation())
            .expect("server handles B initiation");
        b.handle_response(&resp).expect("B handles response");
        // key confirmation：B 先发空 transport 确认会话，
        // 服务端才能向 B 发送。
        let confirm = b.encrypt_transport(&[]).expect("B confirm");
        server_b.decrypt_transport(&confirm).expect("server confirms B");

        // A 发内层包 dst=10.0.0.3（B）。
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 3]);
        packet[20..22].copy_from_slice(&12345u16.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        let encrypted = a.encrypt_transport(&packet).expect("A encrypt");
        let plain = server_a.decrypt_transport(&encrypted)
            .expect("server decrypts A packet");
        // WG transport 明文填充到 16 字节倍数，比较前缀。
        assert!(plain.starts_with(&packet));

        // allowed-ips 路由：dst 10.0.0.3 应选 B（下标 1）。
        let allowed = vec![
            vec![IpNet::parse("10.0.0.2/32").unwrap()],
            vec![IpNet::parse("10.0.0.3/32").unwrap()],
        ];
        let dst = ip_packet_dst(&plain).expect("dst ip");
        assert_eq!(route_peer(&allowed, dst), Some(1));

        // 服务端加密转发给 B，B 解密得原包。
        let forwarded = server_b.encrypt_transport(&plain)
            .expect("server encrypts to B");
        let received = b.decrypt_transport(&forwarded)
            .expect("B decrypts forwarded packet");
        assert!(received.starts_with(&packet));
    }

    // UDP socket 版：真实 listen port + 引擎转发。此前 CI
    // 10s 超时根因是明文填充使 plain == packet 永不成立，
    // 已改填充感知比较；内存版另行覆盖逻辑确定性。
    #[tokio::test]
    async fn listen_port_handshake_and_peer_forwarding() {
        // 环境预检：UDP loopback 不可用（沙箱/CI 限制）时
        // 明确 skip 并打印原因；可用时下方严格断言。
        {
            let probe = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("skip WG server test: UDP bind unavailable: {e}");
                    return;
                }
            };
            let addr = probe.local_addr().unwrap();
            if let Err(e) = probe.send_to(b"ping", addr).await {
                eprintln!("skip WG server test: UDP send unavailable: {e}");
                return;
            }
            let mut b = [0u8; 8];
            match tokio::time::timeout(
                Duration::from_secs(2),
                probe.recv_from(&mut b),
            )
            .await
            {
                Ok(Ok((4, _))) if &b[..4] == b"ping" => {}
                other => {
                    eprintln!(
                        "skip WG server test: UDP loopback echo unavailable: {other:?}"
                    );
                    return;
                }
            }
        }
        let server_private = random_key();
        let server_public = public_from_private(&server_private);
        let a_private = random_key();
        let a_public = public_from_private(&a_private);
        let b_private = random_key();
        let b_public = public_from_private(&b_private);

        // B 的 UDP socket（服务端经 endpoint 主动联系 B 前，
        // B 先向 listen port 发 initiation 建立会话）。
        let b_socket =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b_addr = b_socket.local_addr().unwrap();
        let a_socket =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 选空闲 listen port。
        let probe =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen_port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut cfg = NodeConfig::default();
        cfg.protocol = crate::config::ProtocolKind::Wireguard;
        cfg.private_key = hex(&server_private);
        cfg.self_ip = "10.0.0.1".into();
        cfg.wg_listen_port = listen_port;
        cfg.peers = vec![
            WgPeerConfig {
                public_key: hex(&a_public),
                preshared_key: String::new(),
                allowed_ips: vec!["10.0.0.2/32".into()],
                endpoint: String::new(),
                keepalive: 0,
                client_id: String::new(),
            },
            WgPeerConfig {
                public_key: hex(&b_public),
                preshared_key: String::new(),
                allowed_ips: vec!["10.0.0.3/32".into()],
                endpoint: b_addr.to_string(),
                keepalive: 0,
                client_id: String::new(),
            },
        ];
        let sink: EventSink = std::sync::Arc::new(|_, _| {});
        let engine = WgEngine::new(cfg, sink).unwrap();
        let (_cmd_tx, cmd_rx) = mpsc::channel::<WgCmd>(16);
        tokio::spawn(engine.run(cmd_rx));
        let server_addr: SocketAddr =
            format!("127.0.0.1:{listen_port}").parse().unwrap();

        // B 握手。引擎 bind listen socket 是异步的：固定
        // sleep 后只发一次 initiation，在慢 CI 上可能赶在
        // bind 之前发出而被丢弃（UDP 无重传），随后 recv
        // 超时假失败。改为每 200ms 重发（每次新 initiation，
        // 避免同包重放被服务端 replay 保护丢弃）直到响应，
        // 总预算 10s。
        let mut b_crypto =
            PeerCrypto::new(b_private, server_public, [0u8; 32], None);
        let mut buf = vec![0u8; 2048];
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(10);
        let n = loop {
            let initiation = b_crypto.create_initiation();
            if let Err(e) =
                b_socket.send_to(&initiation, server_addr).await
            {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    // 沙箱环境禁止 UDP 发送时跳过（CI 正常执行）。
                    return;
                }
                panic!("send initiation failed: {e}");
            }
            match tokio::time::timeout(
                Duration::from_millis(500),
                b_socket.recv_from(&mut buf),
            )
            .await
            {
                Ok(Ok((n, _))) => break n,
                Ok(Err(e)) => {
                    // Linux: 引擎尚未 bind 时发包，recv 得
                    // ECONNREFUSED（ICMP port unreachable），
                    // 属时序问题，重发即可，不要 panic。
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "等待 WG 握手响应超时: {e}"
                    );
                }
                Err(_) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "等待 WG 握手响应超时"
                    );
                }
            }
        };
        assert_eq!(buf[0], MSG_RESPONSE);
        b_crypto.handle_response(&buf[..n]).unwrap();
        // 重发产生的多余 initiation 会让服务端建立更新的
        // 会话并逐个响应；排空队列并逐个 handle_response，
        // 使本地密钥与服务端最新会话一致，否则转发包用
        // 新会话加密、本地旧密钥解不开（慢 CI 必现）。
        while let Ok(Ok((n, _))) = tokio::time::timeout(
            Duration::from_millis(300),
            b_socket.recv_from(&mut buf),
        )
        .await
        {
            if buf[0] == MSG_RESPONSE {
                let _ = b_crypto.handle_response(&buf[..n]);
            }
        }

        // key confirmation：responder 会话在收到 initiator
        // 首个 transport 前未确认、不能发送；B 发空包确认，
        // 否则服务端转发给 B 时加密被拒、只排队不发。
        if let Ok(confirm) = b_crypto.encrypt_transport(&[]) {
            let _ = b_socket.send_to(&confirm, server_addr).await;
        }

        // A 握手（无 endpoint 配置，靠 listen 入站 + 漫游）。
        let mut a_crypto =
            PeerCrypto::new(a_private, server_public, [0u8; 32], None);
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(10);
        let n = loop {
            let initiation = a_crypto.create_initiation();
            a_socket
                .send_to(&initiation, server_addr)
                .await
                .unwrap();
            match tokio::time::timeout(
                Duration::from_millis(500),
                a_socket.recv_from(&mut buf),
            )
            .await
            {
                Ok(Ok((n, _))) => break n,
                Ok(Err(e)) => {
                    // Linux: 引擎尚未 bind 时发包，recv 得
                    // ECONNREFUSED（ICMP port unreachable），
                    // 属时序问题，重发即可，不要 panic。
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "等待 WG 握手响应超时: {e}"
                    );
                }
                Err(_) => assert!(
                    tokio::time::Instant::now() < deadline,
                    "等待 A 握手响应超时"
                ),
            }
        };
        assert_eq!(buf[0], MSG_RESPONSE);
        a_crypto.handle_response(&buf[..n]).unwrap();
        // 同 B：排空多余握手响应，同步服务端最新会话。
        while let Ok(Ok((n, _))) = tokio::time::timeout(
            Duration::from_millis(300),
            a_socket.recv_from(&mut buf),
        )
        .await
        {
            if buf[0] == MSG_RESPONSE {
                let _ = a_crypto.handle_response(&buf[..n]);
            }
        }

        // A 发内层包 dst=10.0.0.3（B），服务端应转发给 B。
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 3]);
        packet[20..22].copy_from_slice(&12345u16.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        // 转发同样重发：慢 CI 上单包可能赶在会话表更新前被丢。
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(10);
        // 重发握手可能在 B 的 socket 里留下多余的
        // MSG_RESPONSE（服务端对每次 initiation 都响应），
        // 慢 CI 上它们会排在转发包之前被收到。只接受能
        // 解密为目标包的 MSG_TRANSPORT，其余丢弃继续等，
        // 使测试与时序无关（确定性）。
        let plain = loop {
            let encrypted =
                a_crypto.encrypt_transport(&packet).unwrap();
            a_socket.send_to(&encrypted, server_addr).await.unwrap();
            match tokio::time::timeout(
                Duration::from_millis(200),
                b_socket.recv_from(&mut buf),
            )
            .await
            {
                Ok(Ok((n, _))) => {
                    if buf[0] == MSG_TRANSPORT {
                        if let Ok(plain) =
                            b_crypto.decrypt_transport(&buf[..n])
                        {
                            if plain.starts_with(&packet) {
                                break plain;
                            }
                        }
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "服务端应把 A 的包转发给 B"
                    );
                }
                Ok(Err(e)) => assert!(
                    tokio::time::Instant::now() < deadline,
                    "服务端应把 A 的包转发给 B: {e}"
                ),
                Err(_) => assert!(
                    tokio::time::Instant::now() < deadline,
                    "服务端应把 A 的包转发给 B"
                ),
            }
        };
        assert!(plain.starts_with(&packet));
    }
}

#[cfg(test)]
mod udp_peer_tests {
    use super::*;
    use crate::config::WgPeerConfig;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn v4_packet(
        src: &str,
        src_port: u16,
        dst: &str,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        build_udp_ip_packet(
            src.parse().unwrap(),
            src_port,
            dst.parse().unwrap(),
            dst_port,
            payload,
        )
    }

    fn classify(
        packet: &[u8],
        allow_peer_access: bool,
        peer_ports: &[u16],
    ) -> UdpPeerDecision {
        classify_udp_peer_access(
            packet,
            0,
            Some("10.0.0.1".parse().unwrap()),
            Some("fd00::1".parse().unwrap()),
            allow_peer_access,
            peer_ports,
        )
    }

    #[test]
    fn classify_forward_port_limit_and_drops() {
        let ports = [53u16, 8080];
        // 本机目的 + 开放端口：转回环同端口，key.dst 保留
        // self-ip 供回复合成。
        let packet = v4_packet("10.0.0.2", 53000, "10.0.0.1", 53, b"query");
        match classify(&packet, true, &ports) {
            UdpPeerDecision::Forward {
                key,
                target,
                payload,
            } => {
                assert_eq!(target, "127.0.0.1:53".parse().unwrap());
                assert_eq!(key.dst, "10.0.0.1".parse::<IpAddr>().unwrap());
                assert_eq!(key.peer_idx, 0);
                assert_eq!(payload, b"query");
            }
            _ => panic!("应为 Forward"),
        }
        // v6 本机目的转 [::1] 同端口。
        let packet = build_udp_ip_packet(
            "fd00::2".parse().unwrap(),
            53000,
            "fd00::1".parse().unwrap(),
            8080,
            b"v6query",
        );
        match classify(&packet, true, &ports) {
            UdpPeerDecision::Forward { target, .. } => {
                assert_eq!(target, "[::1]:8080".parse().unwrap());
            }
            _ => panic!("v6 应为 Forward"),
        }
        // 端口未在 passthrough 列表开放：丢弃。
        let packet = v4_packet("10.0.0.2", 53000, "10.0.0.1", 123, b"x");
        assert!(matches!(
            classify(&packet, true, &ports),
            UdpPeerDecision::Dropped
        ));
        // 未开启 allow-peer-access：交回（栈/转发裁决）。
        let packet = v4_packet("10.0.0.2", 53000, "10.0.0.1", 53, b"x");
        assert!(matches!(
            classify(&packet, false, &ports),
            UdpPeerDecision::NotConsumed
        ));
        // 非本机目的交 peer 间转发/栈。
        let packet = v4_packet("10.0.0.2", 53000, "10.0.0.3", 53, b"x");
        assert!(matches!(
            classify(&packet, true, &ports),
            UdpPeerDecision::NotConsumed
        ));
        // 回环/广播/组播/未指定目的丢弃（不绕过端口列表）。
        for dst in ["127.0.0.1", "255.255.255.255", "224.0.0.1", "0.0.0.0"] {
            let packet = v4_packet("10.0.0.2", 53000, dst, 53, b"x");
            assert!(
                matches!(
                    classify(&packet, true, &ports),
                    UdpPeerDecision::Dropped
                ),
                "dst {dst} 应丢弃"
            );
        }
        for dst in ["::1", "ff02::1", "::"] {
            let packet = build_udp_ip_packet(
                "fd00::2".parse().unwrap(),
                53000,
                dst.parse().unwrap(),
                53,
                b"x",
            );
            assert!(
                matches!(
                    classify(&packet, true, &ports),
                    UdpPeerDecision::Dropped
                ),
                "dst {dst} 应丢弃"
            );
        }
        // 伪造源丢弃：回环/广播/组播/未指定/冒充本机。
        for src in ["127.0.0.1", "255.255.255.255", "224.0.0.1", "0.0.0.0", "10.0.0.1"] {
            let packet = v4_packet(src, 53000, "10.0.0.1", 53, b"x");
            assert!(
                matches!(
                    classify(&packet, true, &ports),
                    UdpPeerDecision::Dropped
                ),
                "src {src} 应丢弃"
            );
        }
        // 超限 payload / 分片 / checksum 损坏（目的本机）丢弃。
        let big = vec![0u8; MAX_UDP_PEER_PAYLOAD + 1];
        let packet = v4_packet("10.0.0.2", 53000, "10.0.0.1", 53, &big);
        assert!(matches!(
            classify(&packet, true, &ports),
            UdpPeerDecision::Dropped
        ));
        let mut packet = v4_packet("10.0.0.2", 53000, "10.0.0.1", 53, b"x");
        packet[6] |= 0x20; // MF
        assert!(matches!(
            classify(&packet, true, &ports),
            UdpPeerDecision::Dropped
        ));
        let mut packet = v4_packet("10.0.0.2", 53000, "10.0.0.1", 53, b"x");
        let last = packet.len() - 1;
        packet[last] ^= 0xff;
        assert!(matches!(
            classify(&packet, true, &ports),
            UdpPeerDecision::Dropped
        ));
        // TCP 包交栈（入站 TCP 监听路径不受影响）。
        let mut packet = v4_packet("10.0.0.2", 53000, "10.0.0.1", 8080, b"x");
        packet[9] = 6;
        assert!(matches!(
            classify(&packet, true, &ports),
            UdpPeerDecision::NotConsumed
        ));
    }

    fn peer_engine(
        peer_ports: Vec<u16>,
    ) -> (WgEngine, mpsc::Receiver<WgCmd>) {
        let mut cfg = NodeConfig::default();
        cfg.protocol = crate::config::ProtocolKind::Wireguard;
        cfg.private_key = hex(&random_key());
        cfg.self_ip = "10.0.0.1".into();
        cfg.wg_allow_peer_access = true;
        cfg.wg_peer_ports = peer_ports;
        cfg.peers = vec![WgPeerConfig {
            public_key: hex(&public_from_private(&random_key())),
            preshared_key: String::new(),
            allowed_ips: vec!["10.0.0.2/32".into()],
            endpoint: "127.0.0.1:51820".into(),
            keepalive: 0,
            client_id: String::new(),
        }];
        let sink: EventSink = Arc::new(|_, _| {});
        let mut engine = WgEngine::new(cfg, sink).unwrap();
        let (event_tx, event_rx) = mpsc::channel::<WgCmd>(16);
        engine.inbound_tx = Some(event_tx);
        (engine, event_rx)
    }

    #[tokio::test]
    async fn engine_loopback_echo() {
        // 环境预检：UDP loopback 不可用（沙箱限制）时跳过。
        if let Ok(probe) = tokio::net::UdpSocket::bind("127.0.0.1:0").await {
            let addr = probe.local_addr().unwrap();
            let mut b = [0u8; 8];
            let ok = probe.send_to(b"ping", addr).await.is_ok()
                && tokio::time::timeout(
                    Duration::from_millis(500),
                    probe.recv_from(&mut b),
                )
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
            if !ok {
                eprintln!("UDP loopback 不可用，跳过 WG peer echo 测试");
                return;
            }
        }
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = echo.recv_from(&mut buf).await else {
                    break;
                };
                // 本机服务看到的源应为回环临时端口。
                assert!(from.ip().is_loopback());
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let (mut engine, mut event_rx) = peer_engine(vec![echo_port]);
        // 同一 4 元组连发两包：复用同一 flow、两次回复
        // 源均为 self-ip:同端口。
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            let packet =
                v4_packet("10.0.0.2", 53000, "10.0.0.1", echo_port, payload);
            assert!(engine.try_forward_udp_peer_access(0, &packet));
            assert_eq!(engine.udp_peer_flows.len(), 1);
            let event = tokio::time::timeout(
                Duration::from_secs(2),
                event_rx.recv(),
            )
            .await
            .expect("回复超时")
            .expect("事件通道关闭");
            match event {
                WgCmd::InboundUdpReply { key, packet } => {
                    assert_eq!(key.peer_idx, 0);
                    match parse_udp_packet(&packet) {
                        UdpParse::Parsed(parsed) => {
                            assert_eq!(
                                parsed.src,
                                "10.0.0.1".parse::<IpAddr>().unwrap()
                            );
                            assert_eq!(parsed.src_port, echo_port);
                            assert_eq!(
                                parsed.dst,
                                "10.0.0.2".parse::<IpAddr>().unwrap()
                            );
                            assert_eq!(parsed.dst_port, 53000);
                            assert_eq!(parsed.payload, payload);
                        }
                        _ => panic!("回复包应可解析"),
                    }
                }
                _ => panic!("应为 InboundUdpReply"),
            }
        }
    }

    #[tokio::test]
    async fn does_not_steal_outbound_reply() {
        // passthrough 含出站本地端口 49152 时也不能截走回包。
        let (mut engine, _event_rx) = peer_engine(vec![49152]);
        engine
            .stack
            .open_udp(7, "10.0.0.2".parse().unwrap(), 53)
            .unwrap();
        let packet = v4_packet("10.0.0.2", 53, "10.0.0.1", 49152, b"answer");
        assert!(!engine.try_forward_udp_peer_access(0, &packet));
        assert!(engine.udp_peer_flows.is_empty());
        // 同目的端口但源端口不同：peer 主动入站，正常交付。
        let packet = v4_packet("10.0.0.2", 9999, "10.0.0.1", 49152, b"hello");
        assert!(engine.try_forward_udp_peer_access(0, &packet));
        assert_eq!(engine.udp_peer_flows.len(), 1);
    }

    #[tokio::test]
    async fn flow_cap_evicts_oldest() {
        let (mut engine, _event_rx) = peer_engine(vec![53]);
        // 预填满 flow 表（哑 flow，最旧者 src_port=1）。
        let base = Instant::now();
        for i in 0..MAX_UDP_PEER_FLOWS {
            let (tx, _rx) = mpsc::channel::<Vec<u8>>(1);
            // 泄漏 rx 保持 flow 存活至测试结束（进程内）。
            std::mem::forget(_rx);
            engine.udp_peer_flows.insert(
                UdpPeerKey {
                    peer_idx: 0,
                    src: "10.0.0.2".parse().unwrap(),
                    src_port: (i + 1) as u16,
                    dst: "10.0.0.1".parse().unwrap(),
                    dst_port: 53,
                },
                UdpPeerFlow {
                    id: (i + 1) as u64,
                    tx,
                    last_seen: base + Duration::from_millis(i as u64),
                },
            );
        }
        assert_eq!(engine.udp_peer_flows.len(), MAX_UDP_PEER_FLOWS);
        let packet = v4_packet("10.0.0.2", 60000, "10.0.0.1", 53, b"x");
        assert!(engine.try_forward_udp_peer_access(0, &packet));
        assert_eq!(engine.udp_peer_flows.len(), MAX_UDP_PEER_FLOWS);
        assert!(!engine
            .udp_peer_flows
            .keys()
            .any(|k| k.src_port == 1 && k.dst_port == 53));
        assert!(engine
            .udp_peer_flows
            .keys()
            .any(|k| k.src_port == 60000));
    }
    #[test]
    fn stack_duplicate_id_cancels_old_and_send_udp_counts_errors() {
        let mut stack = WgStack::new(
            Some("10.0.0.2".parse().unwrap()),
            None,
            1280,
        );
        // UDP 同 id 重开：旧会话被 cancel，只剩新目的。
        stack
            .open_udp(5, "10.0.0.3".parse().unwrap(), 53)
            .unwrap();
        stack
            .open_udp(5, "10.0.0.4".parse().unwrap(), 5353)
            .unwrap();
        assert_eq!(stack.udp_conns.len(), 1);
        assert_eq!(
            stack.udp_conns[&5].dst,
            "10.0.0.4".parse::<IpAddr>().unwrap()
        );
        // TCP 同 id 覆盖 UDP：旧 UDP 被 cancel。
        stack
            .connect_tcp(5, "10.0.0.5".parse().unwrap(), 80)
            .unwrap();
        assert!(stack.udp_conns.is_empty());
        assert_eq!(stack.tcp_conns.len(), 1);
        // TCP 同 id 重连：只剩一条、目的为新值。
        stack
            .connect_tcp(5, "10.0.0.6".parse().unwrap(), 443)
            .unwrap();
        assert_eq!(stack.tcp_conns.len(), 1);
        assert_eq!(
            stack.tcp_dst(5),
            Some("10.0.0.6".parse().unwrap())
        );
        // send_udp 失败计数（会话不存在）。
        assert_eq!(stack.udp_send_error_count(), 0);
        assert!(stack.send_udp(999, b"x").is_err());
        assert!(stack.send_udp(5, b"x").is_err());
        assert_eq!(stack.udp_send_error_count(), 2);
    }
}

#[cfg(test)]
mod network_interface_tests {
    use super::*;

    #[test]
    fn route_peer_longest_prefix_wins() {
        let peers = vec![
            vec![IpNet::parse("0.0.0.0/0").unwrap()],
            vec![IpNet::parse("10.0.0.0/8").unwrap()],
            vec![IpNet::parse("10.1.0.0/16").unwrap()],
        ];
        assert_eq!(
            route_peer(&peers, "10.1.2.3".parse().unwrap()),
            Some(2));
        assert_eq!(
            route_peer(&peers, "10.9.2.3".parse().unwrap()),
            Some(1));
        assert_eq!(
            route_peer(&peers, "8.8.8.8".parse().unwrap()),
            Some(0));
    }

    #[test]
    fn pick_addr_prefer_ipv6() {
        let v4: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:51820".parse().unwrap();
        let v4b: SocketAddr = "192.0.2.2:51820".parse().unwrap();
        // 偏好 v6：取首个 v6；无 v6 回退首个不硬失败。
        assert_eq!(pick_addr(&[v4, v6, v4b], true), v6);
        assert_eq!(pick_addr(&[v4, v4b], true), v4);
        // 不偏好：保持解析器顺序。
        assert_eq!(pick_addr(&[v4, v6], false), v4);
        assert_eq!(pick_addr(&[v6, v4], false), v6);
    }

    #[test]
    fn wg_tick_interval_backs_off_when_stack_idle() {
        // urgent 恒 250ms（旧行为不变）。
        assert_eq!(
            wg_tick_interval(true, true, None, true),
            Duration::from_millis(250)
        );
        // 仅栈连接、无栈定时器：退避到 1s（旧固定
        // 250ms 空转唤醒降为 1/4）。
        assert_eq!(
            wg_tick_interval(false, true, None, true),
            Duration::from_secs(1)
        );
        // 栈定时器在区间内按其等待；过短钳到 250ms
        // （不比旧行为更频繁），过长钳到 1s（秒级
        // keepalive/rekey 不被推迟）。
        assert_eq!(
            wg_tick_interval(
                false,
                true,
                Some(Duration::from_millis(600)),
                false
            ),
            Duration::from_millis(600)
        );
        assert_eq!(
            wg_tick_interval(
                false,
                true,
                Some(Duration::from_millis(10)),
                false
            ),
            Duration::from_millis(250)
        );
        assert_eq!(
            wg_tick_interval(
                false,
                true,
                Some(Duration::from_secs(30)),
                false
            ),
            Duration::from_secs(1)
        );
        // 无栈连接：warm 1s / 完全空闲 2s（旧行为）。
        assert_eq!(
            wg_tick_interval(false, false, None, true),
            Duration::from_secs(1)
        );
        assert_eq!(
            wg_tick_interval(false, false, None, false),
            Duration::from_secs(2)
        );
    }

    #[test]
    fn duplicate_peer_public_key_rejected() {
        let json = r#"{"protocol":"wireguard","private_key":"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=","self_ip":"10.0.0.2","peers":[{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["10.0.0.0/24"],"endpoint":"a.example.com:51820"},{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["192.168.0.0/24"],"endpoint":"b.example.com:51820"}]}"#;
        // NodeConfig::parse 已含 validate_config。
        assert!(NodeConfig::parse(json).is_err());
    }
}

#[cfg(test)]
mod underlying_tests {
    use super::*;
    use crate::config::{ProtocolKind, WgPeerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn base_cfg(
        client_private: &[u8; 32],
        server_public: &[u8; 32],
        endpoint: SocketAddr,
    ) -> NodeConfig {
        let mut cfg = NodeConfig::default();
        cfg.protocol = ProtocolKind::Wireguard;
        cfg.private_key = hex(client_private);
        cfg.self_ip = "10.0.0.2".into();
        cfg.peers = vec![WgPeerConfig {
            public_key: hex(server_public),
            preshared_key: String::new(),
            allowed_ips: vec!["10.0.0.0/24".into()],
            endpoint: endpoint.to_string(),
            keepalive: 0,
            client_id: String::new(),
        }];
        cfg
    }

    #[test]
    fn underlying_front_matrix_validated() {
        let client_private = random_key();
        let server_public = public_from_private(&random_key());
        let endpoint: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        // 有 UDP 中继面的前置放行。
        for kind in [
            ProtocolKind::Socks5,
            ProtocolKind::Ss,
            ProtocolKind::Ssr,
            ProtocolKind::Direct,
            ProtocolKind::Masque,
            ProtocolKind::Hysteria2,
            ProtocolKind::Tuic,
            ProtocolKind::Shadowquic,
            ProtocolKind::Wireguard,
            ProtocolKind::Tailscale,
        ] {
            let mut cfg =
                base_cfg(&client_private, &server_public, endpoint);
            let mut via = NodeConfig::default();
            via.protocol = kind;
            cfg.underlying = Some(Box::new(via));
            assert!(
                validate_config(&cfg).is_ok(),
                "{kind:?} 前置应放行"
            );
        }
        // 无 UDP 中继面的前置明确报错，不静默直连。
        for kind in [
            ProtocolKind::Http,
            ProtocolKind::Snell,
            ProtocolKind::Trusttunnel,
            ProtocolKind::Vless,
            ProtocolKind::Trojan,
            ProtocolKind::Vmess,
            ProtocolKind::Ssh,
        ] {
            let mut cfg =
                base_cfg(&client_private, &server_public, endpoint);
            let mut via = NodeConfig::default();
            via.protocol = kind;
            cfg.underlying = Some(Box::new(via));
            let err = validate_config(&cfg)
                .expect_err("无 UDP 中继面前置应报错");
            assert!(
                err.contains("不静默直连"),
                "{kind:?} 错误应说明不静默直连：{err}"
            );
        }
        // listen-port 服务端模式与 underlying 互斥。
        let mut cfg =
            base_cfg(&client_private, &server_public, endpoint);
        cfg.wg_listen_port = 51821;
        let mut via = NodeConfig::default();
        via.protocol = ProtocolKind::Socks5;
        cfg.underlying = Some(Box::new(via));
        assert!(validate_config(&cfg).is_err());
    }

    /// 假 WG 对端：握手应答 + 内层 UDP 回显（src/dst 互换
    /// 合成回复包）。socket 先 recv_from 再 connect 回源，
    /// 发送走已连接形态（沙箱 sendto 限制下亦可跑）。
    async fn spawn_fake_peer(
        server_private: [u8; 32],
        client_public: [u8; 32],
    ) -> SocketAddr {
        let socket =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut crypto = PeerCrypto::new(
                server_private,
                client_public,
                [0u8; 32],
                None,
            );
            let mut buf = vec![0u8; 4096];
            let mut connected = false;
            loop {
                let (n, src) = match socket.recv_from(&mut buf).await
                {
                    Ok(v) => v,
                    Err(_) => return,
                };
                if !connected {
                    if socket.connect(src).await.is_err() {
                        return;
                    }
                    connected = true;
                }
                match buf[0] {
                    MSG_INITIATION => {
                        if let Ok(resp) =
                            crypto.handle_initiation(&buf[..n])
                        {
                            let _ = socket.send(&resp).await;
                        }
                    }
                    MSG_TRANSPORT => {
                        if let Ok(packet) =
                            crypto.decrypt_transport(&buf[..n])
                        {
                            if let UdpParse::Parsed(parsed) =
                                parse_udp_packet(&packet)
                            {
                                let reply = build_udp_ip_packet(
                                    parsed.dst,
                                    parsed.dst_port,
                                    parsed.src,
                                    parsed.src_port,
                                    parsed.payload,
                                );
                                if let Ok(msg) =
                                    crypto.encrypt_transport(&reply)
                                {
                                    let _ =
                                        socket.send(&msg).await;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        });
        addr
    }

    /// 假 socks5 前置：TCP 控制面 UDP ASSOCIATE + UDP 中继
    /// 转发到请求目的、回包带 socks5 UDP 头。记录中继目的
    /// 供断言数据报确实经前置发往 WG endpoint。
    async fn spawn_fake_socks5(
    ) -> (u16, Arc<std::sync::Mutex<Option<SocketAddr>>>) {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let relay =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let relay = Arc::new(relay);
        let seen_dest =
            Arc::new(std::sync::Mutex::new(None::<SocketAddr>));
        // 回程：fwd socket 收对端回包，套 socks5 头经 relay
        // 发回客户端（relay 已 connect 到客户端源地址）。
        let fwd =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fwd = Arc::new(fwd);
        {
            let relay = relay.clone();
            let fwd = fwd.clone();
            let seen_dest = seen_dest.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let (n, src) =
                        match fwd.recv_from(&mut buf).await {
                            Ok(v) => v,
                            Err(_) => return,
                        };
                    let _ = src;
                    let dest = *seen_dest.lock().unwrap();
                    if let Some(dest) = dest {
                        let mut packet = vec![0, 0, 0, 0x01];
                        if let IpAddr::V4(ip) = dest.ip() {
                            packet.extend_from_slice(&ip.octets());
                        }
                        packet.extend_from_slice(
                            &dest.port().to_be_bytes(),
                        );
                        packet.extend_from_slice(&buf[..n]);
                        let _ = relay.send(&packet).await;
                    }
                }
            });
        }
        {
            let relay = relay.clone();
            let fwd = fwd.clone();
            let seen_dest = seen_dest.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut connected = false;
                loop {
                    let (n, src) =
                        match relay.recv_from(&mut buf).await {
                            Ok(v) => v,
                            Err(_) => return,
                        };
                    if !connected {
                        if relay.connect(src).await.is_err() {
                            return;
                        }
                        connected = true;
                    }
                    // socks5 UDP 头：RSV(2)+FRAG+ATYP+ADDR+PORT。
                    if n < 10 || buf[3] != 0x01 {
                        continue;
                    }
                    let dest = SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(
                            buf[4], buf[5], buf[6], buf[7],
                        )),
                        u16::from_be_bytes([buf[8], buf[9]]),
                    );
                    let first = {
                        let mut guard = seen_dest.lock().unwrap();
                        let first = guard.is_none();
                        *guard = Some(dest);
                        first
                    };
                    if first && fwd.connect(dest).await.is_err() {
                        return;
                    }
                    let _ = fwd.send(&buf[10..n]).await;
                }
            });
        }
        tokio::spawn(async move {
            let (mut stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let mut greeting = [0u8; 3];
            if stream.read_exact(&mut greeting).await.is_err() {
                return;
            }
            if stream.write_all(&[0x05, 0x00]).await.is_err() {
                return;
            }
            let mut request = [0u8; 10];
            if stream.read_exact(&mut request).await.is_err() {
                return;
            }
            assert_eq!(request[1], 0x03, "应为 UDP ASSOCIATE");
            let mut reply = vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1];
            reply.extend_from_slice(&relay_addr.port().to_be_bytes());
            if stream.write_all(&reply).await.is_err() {
                return;
            }
            // 控制连接保活到测试结束。
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        (proxy_port, seen_dest)
    }

    /// WG 经 socks5 underlying 前置：握手 + 内层 UDP 回显
    /// 全程经中继（假对端 + 假 socks5，回环已连接 socket
    /// 形态，沙箱可跑；真实 sing-box 实测见
    /// docs/interop-testing.md）。
    #[tokio::test]
    async fn underlying_socks5_relay_handshake_and_udp_echo() {
        let client_private = random_key();
        let client_public = public_from_private(&client_private);
        let server_private = random_key();
        let server_public = public_from_private(&server_private);
        let server_addr =
            spawn_fake_peer(server_private, client_public).await;
        let (proxy_port, seen_dest) = spawn_fake_socks5().await;

        let mut cfg =
            base_cfg(&client_private, &server_public, server_addr);
        let mut via = NodeConfig::default();
        via.protocol = ProtocolKind::Socks5;
        via.host = "127.0.0.1".into();
        via.port = proxy_port;
        cfg.underlying = Some(Box::new(via));

        let (event_tx, mut event_rx) =
            tokio::sync::mpsc::unbounded_channel::<(u64, Event)>();
        let sink: EventSink = Arc::new(move |id, ev| {
            let _ = event_tx.send((id, ev));
        });
        let engine = WgEngine::new(cfg, sink).unwrap();
        let (cmd_tx, cmd_rx) = mpsc::channel::<WgCmd>(16);
        tokio::spawn(engine.run(cmd_rx));

        cmd_tx
            .send(WgCmd::OpenUdp {
                conn_id: 7,
                target_host: "10.0.0.1".into(),
                target_port: 5353,
            })
            .await
            .unwrap();
        // 等 Connected 后发数据报（握手经中继完成前内层包
        // 会排队，Connected 只代表栈会话已开）。
        let payload = b"wg-underlying-echo".to_vec();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut sent = false;
        loop {
            assert!(
                Instant::now() < deadline,
                "经 socks5 前置的 WG UDP 回显超时"
            );
            match tokio::time::timeout(
                Duration::from_millis(200),
                event_rx.recv(),
            )
            .await
            {
                Ok(Some((7, Event::Connected))) if !sent => {
                    sent = true;
                    cmd_tx
                        .send(WgCmd::UdpData {
                            conn_id: 7,
                            data: payload.clone(),
                        })
                        .await
                        .unwrap();
                }
                Ok(Some((7, Event::UdpData(data)))) => {
                    assert_eq!(&data[..], &payload[..]);
                    break;
                }
                Ok(Some((_, Event::Error(e)))) => {
                    panic!("WG underlying 出错：{e}");
                }
                Ok(Some(_)) => {}
                Ok(None) => panic!("事件通道断开"),
                Err(_) => {
                    // UDP 无可靠语义：握手未完成时首包可能
                    // 排队过期，重发保活。
                    if sent {
                        let _ = cmd_tx
                            .send(WgCmd::UdpData {
                                conn_id: 7,
                                data: payload.clone(),
                            })
                            .await;
                    }
                }
            }
        }
        // 数据报确实经 socks5 中继发往 WG endpoint。
        assert_eq!(*seen_dest.lock().unwrap(), Some(server_addr));
    }

    /// allow-peer-access 真实 peer 形态（回环）：对端经 WG
    /// 会话向本机 self-ip:passthrough 端口发 UDP，本机同
    /// 端口 UDP 服务回显，回复经会话回到对端。引擎主动
    /// 握手（keepalive），对端应答后发包。
    #[tokio::test]
    async fn allow_peer_access_udp_local_delivery_echo() {
        // 本机 UDP echo 服务（回环同端口交付目标）。
        let echo =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut connected = false;
            loop {
                let (n, src) = match echo.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(_) => return,
                };
                if !connected {
                    if echo.connect(src).await.is_err() {
                        return;
                    }
                    connected = true;
                }
                let _ = echo.send(&buf[..n]).await;
            }
        });

        let client_private = random_key();
        let client_public = public_from_private(&client_private);
        let peer_private = random_key();
        let peer_public = public_from_private(&peer_private);

        // 对端 socket：应答引擎握手后向 self-ip:echo_port
        // 发内层 UDP，校验回显。
        let peer_socket =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_socket.local_addr().unwrap();

        let mut cfg =
            base_cfg(&client_private, &peer_public, peer_addr);
        cfg.wg_allow_peer_access = true;
        cfg.wg_peer_ports = vec![echo_port];
        cfg.peers[0].keepalive = 1;

        let sink: EventSink = Arc::new(|_, _| {});
        let engine = WgEngine::new(cfg, sink).unwrap();
        let (_cmd_tx, cmd_rx) = mpsc::channel::<WgCmd>(16);
        tokio::spawn(engine.run(cmd_rx));

        let mut crypto =
            PeerCrypto::new(peer_private, client_public, [0u8; 32], None);
        let mut buf = vec![0u8; 4096];
        let payload = b"peer-access-udp".to_vec();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut connected = false;
        let mut sent_at: Option<Instant> = None;
        loop {
            assert!(
                Instant::now() < deadline,
                "allow-peer-access UDP 本机交付回显超时"
            );
            match tokio::time::timeout(
                Duration::from_millis(300),
                peer_socket.recv_from(&mut buf),
            )
            .await
            {
                Ok(Ok((n, src))) => {
                    if !connected {
                        peer_socket.connect(src).await.unwrap();
                        connected = true;
                    }
                    match buf[0] {
                        MSG_INITIATION => {
                            if let Ok(resp) =
                                crypto.handle_initiation(&buf[..n])
                            {
                                let _ =
                                    peer_socket.send(&resp).await;
                            }
                        }
                        MSG_TRANSPORT => {
                            if let Ok(packet) =
                                crypto.decrypt_transport(&buf[..n])
                            {
                                if let UdpParse::Parsed(parsed) =
                                    parse_udp_packet(&packet)
                                {
                                    assert_eq!(
                                        parsed.payload,
                                        &payload[..]
                                    );
                                    assert_eq!(
                                        parsed.src_port, echo_port
                                    );
                                    return;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Err(_)) | Err(_) => {}
            }
            // 会话建立后（responder 需先收 initiator 的
            // transport 确认才能发送：引擎 flush_queued
            // 会发空包确认）周期重发内层包直到回显。
            if connected
                && crypto.has_session()
                && sent_at
                    .map(|t| t.elapsed() > Duration::from_millis(500))
                    .unwrap_or(true)
            {
                let packet = build_udp_ip_packet(
                    "10.0.0.1".parse().unwrap(),
                    40000,
                    "10.0.0.2".parse().unwrap(),
                    echo_port,
                    &payload,
                );
                if let Ok(msg) = crypto.encrypt_transport(&packet) {
                    let _ = peer_socket.send(&msg).await;
                    sent_at = Some(Instant::now());
                }
            }
        }
    }
    /// 假 WG 对端（栈回显版）：握手应答 + 内层 TCP
    /// echo（WgStack listen 80）+ 内层 UDP 原样回显
    /// （src/dst 互换合成回复包）。
    async fn spawn_fake_peer_stack(
        server_private: [u8; 32],
        client_public: [u8; 32],
    ) -> SocketAddr {
        let socket =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut crypto = PeerCrypto::new(
                server_private,
                client_public,
                [0u8; 32],
                None,
            );
            let mut stack = WgStack::new(
                Some("10.0.0.1".parse().unwrap()),
                None,
                1280,
            );
            stack.listen_tcp(80).unwrap();
            let mut buf = vec![0u8; 4096];
            let mut connected = false;
            loop {
                let received = tokio::time::timeout(
                    Duration::from_millis(20),
                    socket.recv_from(&mut buf),
                )
                .await;
                if let Ok(Ok((n, src))) = received {
                    if !connected {
                        if socket.connect(src).await.is_err() {
                            return;
                        }
                        connected = true;
                    }
                    match buf[0] {
                        MSG_INITIATION => {
                            if let Ok(resp) =
                                crypto.handle_initiation(&buf[..n])
                            {
                                let _ = socket.send(&resp).await;
                            }
                        }
                        MSG_TRANSPORT => {
                            if let Ok(packet) =
                                crypto.decrypt_transport(&buf[..n])
                            {
                                if let UdpParse::Parsed(parsed) =
                                    parse_udp_packet(&packet)
                                {
                                    let reply = build_udp_ip_packet(
                                        parsed.dst,
                                        parsed.dst_port,
                                        parsed.src,
                                        parsed.src_port,
                                        parsed.payload,
                                    );
                                    if let Ok(msg) =
                                        crypto.encrypt_transport(&reply)
                                    {
                                        let _ =
                                            socket.send(&msg).await;
                                    }
                                } else if !packet.is_empty() {
                                    stack.input_packet(packet);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                let (packets, events) = stack.poll();
                for event in events {
                    match event {
                        StackEvent::TcpData { id, data } => {
                            stack.send_tcp(id, &data);
                        }
                        StackEvent::TcpClosed { id } => {
                            stack.close_write_tcp(id);
                        }
                        _ => {}
                    }
                }
                let (packets2, _) = stack.poll();
                if connected {
                    for inner in packets.into_iter().chain(packets2) {
                        if let Ok(sealed) =
                            crypto.encrypt_transport(&inner)
                        {
                            let _ = socket.send(&sealed).await;
                        }
                    }
                }
            }
        });
        addr
    }

    /// WireGuard 作 underlying-proxy 前置：TCP 链式
    /// 建连回显（第二次复用共享引擎）+ UDP 中继回显
    /// + 配置无效失败原因带「前置 WireGuard」。
    #[tokio::test]
    async fn wireguard_as_underlying_proxy_tcp_and_udp_loopback() {
        let client_private = random_key();
        let client_public = public_from_private(&client_private);
        let server_private = random_key();
        let server_public = public_from_private(&server_private);
        let server_addr =
            spawn_fake_peer_stack(server_private, client_public).await;
        let wg_cfg =
            base_cfg(&client_private, &server_public, server_addr);

        // TCP 链式：主节点 underlying=WG，dial 到内层
        // 10.0.0.1:80 回显两次（共享引擎/会话）。
        for payload in [b"via wg 1".as_slice(), b"via wg 2".as_slice()] {
            let mut main_cfg = NodeConfig::default();
            main_cfg.protocol = ProtocolKind::Ss;
            main_cfg.host = "10.0.0.1".into();
            main_cfg.port = 80;
            main_cfg.underlying = Some(Box::new(wg_cfg.clone()));
            let mut stream =
                crate::chain::dial_tcp(&main_cfg, "10.0.0.1", 80)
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

        // UDP 中继 socket 回显（握手已建立，首包即达；
        // 仍重发保活防 UDP 丢包抖动）。
        let target: SocketAddr = "10.0.0.1:5353".parse().unwrap();
        let socket =
            crate::chain::open_udp_relay_socket(&wg_cfg, target)
                .await
                .unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut buf = [0u8; 2048];
        loop {
            assert!(Instant::now() < deadline, "WG 前置 UDP 回显超时");
            socket
                .try_send(&quinn::udp::Transmit {
                    destination: target,
                    ecn: None,
                    contents: b"udp via wg",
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
                            std::task::Poll::Ready(Err(e)) => {
                                panic!("{e}")
                            }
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
                assert_eq!(&buf[..meta.len], b"udp via wg");
                break;
            }
        }
        drop(socket);

        // 配置无效（私钥非法）：失败原因带「前置」。
        let mut bad_wg = wg_cfg.clone();
        bad_wg.private_key = "not-a-key".into();
        let mut main_cfg = NodeConfig::default();
        main_cfg.protocol = ProtocolKind::Ss;
        main_cfg.host = "10.0.0.1".into();
        main_cfg.port = 80;
        main_cfg.underlying = Some(Box::new(bad_wg));
        let err = crate::chain::dial_tcp(&main_cfg, "10.0.0.1", 80)
            .await
            .err()
            .expect("私钥非法应失败");
        assert!(err.contains("前置 WireGuard"), "{err}");
    }

    /// 嵌套链：ss 主节点 -> WG 前置 -> socks5 前置 ->
    /// 假 WG 对端。WG 引擎数据报经 socks5 UDP 中继，
    /// 内层 TCP 回显全程走两级前置。
    #[tokio::test]
    async fn nested_wg_front_over_socks5_loopback() {
        let client_private = random_key();
        let client_public = public_from_private(&client_private);
        let server_private = random_key();
        let server_public = public_from_private(&server_private);
        let server_addr =
            spawn_fake_peer_stack(server_private, client_public).await;
        let (proxy_port, seen_dest) = spawn_fake_socks5().await;
        let mut wg_cfg =
            base_cfg(&client_private, &server_public, server_addr);
        let mut via = NodeConfig::default();
        via.protocol = ProtocolKind::Socks5;
        via.host = "127.0.0.1".into();
        via.port = proxy_port;
        wg_cfg.underlying = Some(Box::new(via));
        let mut main_cfg = NodeConfig::default();
        main_cfg.protocol = ProtocolKind::Ss;
        main_cfg.host = "10.0.0.1".into();
        main_cfg.port = 80;
        main_cfg.underlying = Some(Box::new(wg_cfg));
        let mut stream =
            crate::chain::dial_tcp(&main_cfg, "10.0.0.1", 80)
                .await
                .unwrap();
        stream.write_all(b"nested wg").await.unwrap();
        let mut buf = [0u8; 9];
        tokio::time::timeout(
            Duration::from_secs(15),
            stream.read_exact(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf, b"nested wg");
        assert_eq!(*seen_dest.lock().unwrap(), Some(server_addr));
    }

}
