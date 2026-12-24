//! Tailscale 客户端子集（批次 D，Rust）：开源协议互操作实现，
//! 优先兼容 Headscale 等自托管控制面。
//!
//! 已实现子集（对照完整客户端如实标注，不冒充完整）：
//! - 控制面 ts2021：GET /key?v=142 取控制面公钥、
//!   Noise_IK_25519_ChaChaPoly_BLAKE2s 握手（prologue
//!   "Tailscale Control Protocol v142"）、HTTP upgrade
//!   POST /ts2021、加密 record 帧（0x04||lenBE||ct）、
//!   early payload、record 内 HTTP/2（h2 crate）；
//! - 注册：POST /machine/register（auth key、节点/机器/
//!   disco 密钥、hostname、ephemeral、tags）；
//! - netmap：POST /machine/map 流式长连接，帧为
//!   u32LE 长度 + JSON（不请求 Compress，避免 zstd 依赖），
//!   Peers 全量/PeersRemoved/PeersChanged/OnlineChange/
//!   PeersChangedPatch 增量应用，断线重连；
//! - 数据面：复用批次 C WireGuard PeerCrypto + smoltcp
//!   客户端栈（WgStack），每 peer 一会话、allowed-ips
//!   最长前缀选路、入站源地址校验；
//! - DERP 中继回退：TLS upgrade GET /derp、帧编解码、
//!   ClientInfo/ServerInfo NaCl box 握手、NotePreferred、
//!   Send/RecvPacket、Ping/Pong；连接 home region 与
//!   peer 所在 region（上限 4 个 region）；
//! - 直连路径（magicsock 子集）：peer Endpoints 直连 UDP、
//!   disco ping/pong（经 UDP 与 DERP）、STUN binding
//!   探测学习本机 endpoint 并上报控制面、收到 pong/WG
//!   响应后优先直连、无直连时 DERP 回退；
//! - MagicDNS 基础：peer Name（*.ts.net 等后缀）与短名、
//!   DNSConfig ExtraRecords、100.64.0.0/10 与 fd7a:115c:a1e0::/48
//!   寻址；域名目标优先 MagicDNS，其次隧道内 DNS resolver，
//!   否则本地解析（泄漏面见 README）；
//! - 出口节点（none/auto/显式选择器）与子网路由
//!   （accept-routes）参数解析与选路。
//!
//! 未实现/限制（配置出现明确报错或 README 注明）：
//! - interactive-login（浏览器 SSO）：AuthURL 经
//!   Event::Notice 回报 App 显示/打开，轮询注册至批准；
//! - allow-peer-access / advertise-exit-node /
//!   advertise-routes 已接线（RoutableIPs 通告 + 入站 TCP
//!   转发 + 入站 UDP 转发：exit/子网路由目的按 4 元组建
//!   真实 UDP socket 出去，allow-peer-access 下目的为本
//!   节点 tailnet IP 的 UDP 转本机同端口服务，回复均合成
//!   IP 包经 WG/DERP 回 peer；两类共用 flow 表，上限
//!   128 flow、每 flow 队列 16、60s idle、单包 payload
//!   <=2048B 不分片重组，超限/分片包与回环/广播/组播
//!   目的丢弃；本机服务看到的源为回环临时端口，与入站
//!   TCP 转发一致）；
//! - 身份持久化：未配置 machine-key/node-key/disco-key 时
//!   每次引擎启动生成新身份重新注册（auth key 须可复用）；
//! - magicsock 完整 NAT 打洞（birthday probing、UPnP/
//!   NAT-PMP、peer relay、endpoint 依赖型 NAT 探测、
//!   路径质量评分）未实现，只有上述子集；
//! - Tailnet Lock、ACL packet filter 本地执行、App
//!   Connector、Serve/Funnel、SSH、文件传输未实现；
//! - 未与真实 Tailscale/Headscale 服务端互通实测，
//!   回环假控制面/DERP 测试覆盖见 tests/batch_d_tests.rs。
//!
//! 协议依据：Tailscale 开源客户端公开协议行为（ts2021 /
//! DERP / disco / STUN 线格式）与 Headscale 兼容面自研，
//! 未复制商标素材与专有代码。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::config::NodeConfig;
use crate::quic_client::{Event, EventSink};
use crate::tls_client::{TlsOptions, IO_TIMEOUT};
use crate::wireguard::{
    hash, public_from_private, IpNet, PeerCrypto, StackEvent, WgStack,
    MSG_COOKIE, MSG_INITIATION, MSG_RESPONSE, MSG_TRANSPORT,
};

pub const CAPVER: u32 = 142;
pub const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";

pub fn validate_config(cfg: &NodeConfig) -> Result<(), String> {
    // allow-peer-access / advertise-exit-node / advertise-routes
    // 已接线：RoutableIPs 上报控制面，入站 TCP 转发本机同端口
    // 或真实目的，入站 UDP 按目的分流 exit/子网路由或本机
    // 同端口服务（见 try_forward_udp_inbound，上限与丢弃
    // 语义在该处注明）。
    let has_keys = !cfg.machine_key.is_empty() && !cfg.node_key.is_empty();
    if cfg.auth_key.is_empty() && !has_keys && !cfg.interactive_login {
        return Err(
            "tailscale 缺少 auth-key（或开启 interactive-login 账号登录；\
             或同时提供 machine-key/node-key 复用已注册身份）"
                .into(),
        );
    }
    parse_control_url(&cfg.control_url)?;
    if cfg.mtu != 0 && !(576..=1420).contains(&cfg.mtu) {
        return Err(format!(
            "tailscale mtu={} 超出 576-1420",
            cfg.mtu
        ));
    }
    for (name, raw) in [
        ("machine-key", &cfg.machine_key),
        ("node-key", &cfg.node_key),
        ("disco-key", &cfg.disco_key),
    ] {
        if !raw.is_empty() && parse_private_key(raw).is_none() {
            return Err(format!(
                "tailscale {name} 应为 32 字节私钥的 base64/64 hex（可带 privkey: 前缀）"
            ));
        }
    }
    for tag in &cfg.tags {
        if !tag.starts_with("tag:") {
            return Err(format!(
                "tailscale tag 应以 tag: 开头：{tag}"
            ));
        }
    }
    for dns in &cfg.dns_servers {
        if dns.parse::<IpAddr>().is_err() {
            return Err(format!(
                "tailscale dns-server 应为 IP 字面量：{dns}"
            ));
        }
    }
    if !crate::tls_client::valid_ip_version(&cfg.ip_version) {
        return Err(format!(
            "tailscale ip-version={} 未知（prefer-ipv4/prefer-ipv6/v4-only/v6-only）",
            cfg.ip_version
        ));
    }
    Ok(())
}

/// 入站 UDP 转发调试日志开关（ORBIT_TS_DEBUG=1，默认关；
/// 真机/互通排障用，生产不输出）。
fn ts_debug() -> bool {
    static DEBUG: std::sync::OnceLock<bool> =
        std::sync::OnceLock::new();
    *DEBUG.get_or_init(|| {
        std::env::var("ORBIT_TS_DEBUG").as_deref() == Ok("1")
    })
}

/// ip-version 是否允许该地址族（v4/v6-only 过滤，
/// prefer-* 与空均允许）。IP 字面量/隧道 DNS 结果共用。
fn ip_version_allows(ip: IpAddr, ip_version: &str) -> bool {
    !crate::tls_client::filter_sort_ips(vec![ip], ip_version, None)
        .is_empty()
}

/// 隧道内 DNS qtype 按 ip-version 选：v4-only 必 A、
/// v6-only 必 AAAA，prefer-* 优先对应族（本节点无该族
/// 地址时回退另一族，避免查到也连不上），未声明沿用
/// prefer_ipv6 布尔语义。
fn dns_qtype_for(
    ip_version: &str,
    prefer_ipv6: bool,
    has_v4: bool,
    has_v6: bool,
) -> u16 {
    match ip_version.trim().to_ascii_lowercase().as_str() {
        "v4-only" | "ipv4-only" => 1,
        "v6-only" | "ipv6-only" => 28,
        "prefer-ipv6" => {
            if has_v6 {
                28
            } else {
                1
            }
        }
        "prefer-ipv4" => {
            if has_v4 {
                1
            } else {
                28
            }
        }
        _ => {
            if prefer_ipv6 && has_v6 {
                28
            } else if has_v4 {
                1
            } else {
                28
            }
        }
    }
}

/// 解析控制面 URL -> (https, host, port)。
pub fn parse_control_url(
    raw: &str,
) -> Result<(bool, String, u16), String> {
    let raw = if raw.trim().is_empty() {
        DEFAULT_CONTROL_URL
    } else {
        raw.trim()
    };
    let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!(
            "tailscale control-url 应以 https:// 开头：{raw}"
        ));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if !path.is_empty() && path != "/" {
        return Err(format!(
            "tailscale control-url 不支持路径前缀：{raw}"
        ));
    }
    if authority.contains('@') {
        return Err("tailscale control-url 不支持 userinfo".into());
    }
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let close = r
            .find(']')
            .ok_or_else(|| format!("control-url 无效：{raw}"))?;
        let host = &r[..close];
        let port = match r[close + 1..].strip_prefix(':') {
            Some(p) => p
                .parse()
                .map_err(|_| format!("control-url 端口无效：{raw}"))?,
            None => {
                if https {
                    443
                } else {
                    80
                }
            }
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(format!(
                "tailscale control-url IPv6 须加方括号：{raw}"
            ));
        }
        (
            h.to_string(),
            p.parse()
                .map_err(|_| format!("control-url 端口无效：{raw}"))?,
        )
    } else {
        (
            authority.to_string(),
            if https { 443 } else { 80 },
        )
    };
    if host.is_empty() || port == 0 {
        return Err(format!("tailscale control-url 无效：{raw}"));
    }
    Ok((https, host, port))
}

// MARK: - 密钥文本形态（mkey:/nodekey:/discokey:/privkey: + hex）

pub fn format_key(prefix: &str, key: &[u8; 32]) -> String {
    let mut out = String::with_capacity(prefix.len() + 65);
    out.push_str(prefix);
    out.push(':');
    for b in key {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn parse_key_text(raw: &str) -> Option<[u8; 32]> {
    let hex = raw.rsplit(':').next()?;
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// 私钥：privkey:<hex> / 64 hex / base64(32B)。
pub fn parse_private_key(raw: &str) -> Option<[u8; 32]> {
    let raw = raw.trim();
    if let Some(k) = parse_key_text(raw) {
        return Some(k);
    }
    crate::wireguard::parse_key(raw)
}

fn random_key() -> [u8; 32] {
    let v = crate::random_bytes(32);
    let mut k = [0u8; 32];
    k.copy_from_slice(&v);
    k
}

#[derive(Clone)]
pub struct Identity {
    pub machine_private: [u8; 32],
    pub node_private: [u8; 32],
    pub disco_private: [u8; 32],
}

impl Identity {
    pub fn from_config(cfg: &NodeConfig) -> Self {
        Self {
            machine_private: parse_private_key(&cfg.machine_key)
                .unwrap_or_else(random_key),
            node_private: parse_private_key(&cfg.node_key)
                .unwrap_or_else(random_key),
            disco_private: parse_private_key(&cfg.disco_key)
                .unwrap_or_else(random_key),
        }
    }
    pub fn machine_public(&self) -> [u8; 32] {
        public_from_private(&self.machine_private)
    }
    pub fn node_public(&self) -> [u8; 32] {
        public_from_private(&self.node_private)
    }
    pub fn disco_public(&self) -> [u8; 32] {
        public_from_private(&self.disco_private)
    }
}

// MARK: - Noise IK（ts2021 控制面）
//
// Noise_IK_25519_ChaChaPoly_BLAKE2s：
//   -> e, es, s, ss
//   <- e, ee, se
// prologue = "Tailscale Control Protocol v{capver}"，
// 预消息为服务端静态公钥。HKDF 为 Noise 式 BLAKE2s HMAC
// 链（与 WireGuard 同构造，复用公式自研）。
// initiation 线格式：u16BE capver || 0x01 || u16BE 96 ||
// e(32) || enc(s)(48) || enc(empty) tag(16)；
// response：0x02 || u16BE 48 || e(32) || tag(16)。
// record：0x04 || u16BE len || ciphertext，nonce 为
// 0^32 || counter u64BE（注意与 WireGuard 小端不同）。

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    use blake2::digest::Digest as _;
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
    let inner = blake2::Blake2s256::new()
        .chain_update(ipad)
        .chain_update(data)
        .finalize();
    blake2::Blake2s256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize()
        .into()
}

fn noise_hkdf2(chain: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let t = hmac_blake2s(chain, input);
    let out1 = hmac_blake2s(&t, &[0x01]);
    let mut buf = out1.to_vec();
    buf.push(0x02);
    let out2 = hmac_blake2s(&t, &buf);
    (out1, out2)
}

fn dh(private: &[u8; 32], public: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*private);
    *secret
        .diffie_hellman(&PublicKey::from(*public))
        .as_bytes()
}

fn chacha_seal_be(
    key: &[u8; 32],
    counter: u64,
    plaintext: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .expect("chacha seal")
}

fn chacha_open_be(
    key: &[u8; 32],
    counter: u64,
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: ciphertext, aad },
        )
        .map_err(|_| "tailscale Noise 解密失败".to_string())
}

struct SymmetricState {
    chain: [u8; 32],
    hash_state: [u8; 32],
    key: Option<[u8; 32]>,
    nonce: u64,
}

impl SymmetricState {
    fn new(prologue: &[u8], responder_static: &[u8; 32]) -> Self {
        let name = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
        let chain = hash(name);
        let mut state = Self {
            chain,
            hash_state: chain,
            key: None,
            nonce: 0,
        };
        state.mix_hash(prologue);
        state.mix_hash(responder_static);
        state
    }
    fn mix_hash(&mut self, data: &[u8]) {
        let mut buf = self.hash_state.to_vec();
        buf.extend_from_slice(data);
        self.hash_state = hash(&buf);
    }
    fn mix_key(&mut self, input: &[u8]) {
        let (chain, key) = noise_hkdf2(&self.chain, input);
        self.chain = chain;
        self.key = Some(key);
        self.nonce = 0;
    }
    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let ciphertext = match &self.key {
            Some(key) => {
                let ct = chacha_seal_be(
                    key,
                    self.nonce,
                    plaintext,
                    &self.hash_state,
                );
                self.nonce += 1;
                ct
            }
            None => plaintext.to_vec(),
        };
        self.mix_hash(&ciphertext);
        ciphertext
    }
    fn decrypt_and_hash(
        &mut self,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String> {
        let plaintext = match &self.key {
            Some(key) => {
                let pt = chacha_open_be(
                    key,
                    self.nonce,
                    ciphertext,
                    &self.hash_state,
                )?;
                self.nonce += 1;
                pt
            }
            None => ciphertext.to_vec(),
        };
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }
    fn split(&self) -> ([u8; 32], [u8; 32]) {
        noise_hkdf2(&self.chain, &[])
    }
}

pub fn prologue(capver: u32) -> Vec<u8> {
    format!("Tailscale Control Protocol v{capver}").into_bytes()
}

/// 客户端 Noise 握手状态（initiation 已生成，等待 response）。
pub struct NoiseClientHandshake {
    state: SymmetricState,
    ephemeral_private: [u8; 32],
    machine_private: [u8; 32],
}

impl NoiseClientHandshake {
    pub fn new(
        capver: u32,
        machine_private: [u8; 32],
        server_public: [u8; 32],
    ) -> (Self, Vec<u8>) {
        Self::with_ephemeral(
            capver,
            machine_private,
            server_public,
            random_key(),
        )
    }

    pub fn with_ephemeral(
        capver: u32,
        machine_private: [u8; 32],
        server_public: [u8; 32],
        ephemeral_private: [u8; 32],
    ) -> (Self, Vec<u8>) {
        let machine_public = public_from_private(&machine_private);
        let ephemeral_public = public_from_private(&ephemeral_private);
        let mut state =
            SymmetricState::new(&prologue(capver), &server_public);
        state.mix_hash(&ephemeral_public);
        state.mix_key(&dh(&ephemeral_private, &server_public));
        let enc_static = state.encrypt_and_hash(&machine_public);
        state.mix_key(&dh(&machine_private, &server_public));
        let enc_empty = state.encrypt_and_hash(&[]);
        let mut initiation = Vec::with_capacity(101);
        initiation.extend_from_slice(&(capver as u16).to_be_bytes());
        initiation.push(0x01);
        initiation.extend_from_slice(&96u16.to_be_bytes());
        initiation.extend_from_slice(&ephemeral_public);
        initiation.extend_from_slice(&enc_static);
        initiation.extend_from_slice(&enc_empty);
        (
            Self {
                state,
                ephemeral_private,
                machine_private,
            },
            initiation,
        )
    }

    /// 处理 response（51B），返回传输层（客户端 send=k1，
    /// recv=k2）。
    pub fn complete(
        mut self,
        response: &[u8],
    ) -> Result<NoiseTransport, String> {
        if response.len() >= 1 && response[0] == 0x03 {
            // 未认证错误帧：0x03 || u16BE len || 文本。
            let text = if response.len() > 3 {
                String::from_utf8_lossy(&response[3..]).to_string()
            } else {
                String::new()
            };
            return Err(format!("tailscale 控制面拒绝握手：{text}"));
        }
        if response.len() != 51
            || response[0] != 0x02
            || u16::from_be_bytes(response[1..3].try_into().unwrap())
                != 48
        {
            return Err(format!(
                "tailscale Noise response 格式不符（{}B）",
                response.len()
            ));
        }
        let server_ephemeral: [u8; 32] =
            response[3..35].try_into().unwrap();
        self.state.mix_hash(&server_ephemeral);
        self.state
            .mix_key(&dh(&self.ephemeral_private, &server_ephemeral));
        self.state
            .mix_key(&dh(&self.machine_private, &server_ephemeral));
        let empty = self.state.decrypt_and_hash(&response[35..51])?;
        if !empty.is_empty() {
            return Err("tailscale Noise response 空载荷不符".into());
        }
        let (send_key, recv_key) = self.state.split();
        Ok(NoiseTransport {
            send_key,
            recv_key,
            send_counter: 0,
            recv_counter: 0,
        })
    }
}

/// 服务端侧握手（假控制面测试用；生产只做客户端）。
pub struct NoiseServerHandshake {
    state: SymmetricState,
    server_private: [u8; 32],
    client_ephemeral: [u8; 32],
    pub client_machine_public: [u8; 32],
}

impl NoiseServerHandshake {
    pub fn accept(
        capver: u32,
        server_private: [u8; 32],
        initiation: &[u8],
    ) -> Result<Self, String> {
        if initiation.len() != 101
            || u16::from_be_bytes(initiation[0..2].try_into().unwrap())
                as u32
                != capver
            || initiation[2] != 0x01
            || u16::from_be_bytes(initiation[3..5].try_into().unwrap())
                != 96
        {
            return Err("tailscale Noise initiation 格式不符".into());
        }
        let server_public = public_from_private(&server_private);
        let mut state =
            SymmetricState::new(&prologue(capver), &server_public);
        let client_ephemeral: [u8; 32] =
            initiation[5..37].try_into().unwrap();
        state.mix_hash(&client_ephemeral);
        state.mix_key(&dh(&server_private, &client_ephemeral));
        let machine_public = state.decrypt_and_hash(&initiation[37..85])?;
        if machine_public.len() != 32 {
            return Err("tailscale Noise 静态公钥长度不符".into());
        }
        let mut client_machine_public = [0u8; 32];
        client_machine_public.copy_from_slice(&machine_public);
        state.mix_key(&dh(&server_private, &client_machine_public));
        let empty = state.decrypt_and_hash(&initiation[85..101])?;
        if !empty.is_empty() {
            return Err("tailscale Noise initiation 空载荷不符".into());
        }
        Ok(Self {
            state,
            server_private,
            client_ephemeral,
            client_machine_public,
        })
    }

    pub fn respond(
        mut self,
    ) -> (Vec<u8>, NoiseTransport) {
        let ephemeral_private = random_key();
        let ephemeral_public = public_from_private(&ephemeral_private);
        self.state.mix_hash(&ephemeral_public);
        self.state
            .mix_key(&dh(&ephemeral_private, &self.client_ephemeral));
        self.state.mix_key(&dh(
            &ephemeral_private,
            &self.client_machine_public,
        ));
        let enc_empty = self.state.encrypt_and_hash(&[]);
        let mut response = Vec::with_capacity(51);
        response.push(0x02);
        response.extend_from_slice(&48u16.to_be_bytes());
        response.extend_from_slice(&ephemeral_public);
        response.extend_from_slice(&enc_empty);
        let _ = self.server_private;
        let (k1, k2) = self.state.split();
        // 服务端 send=k2，recv=k1（与客户端相反）。
        (
            response,
            NoiseTransport {
                send_key: k2,
                recv_key: k1,
                send_counter: 0,
                recv_counter: 0,
            },
        )
    }
}

/// Noise record 传输：0x04 || u16BE len || ciphertext，
/// 单 record 明文上限 4077（总长 ≤4096 含头与 tag）。
#[derive(Clone)]
pub struct NoiseTransport {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_counter: u64,
    recv_counter: u64,
}

pub const NOISE_MAX_PLAINTEXT: usize = 4096 - 3 - 16;

impl NoiseTransport {
    pub fn encrypt_records(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if plaintext.is_empty() {
            return out;
        }
        for chunk in plaintext.chunks(NOISE_MAX_PLAINTEXT) {
            let ct = chacha_seal_be(
                &self.send_key,
                self.send_counter,
                chunk,
                &[],
            );
            self.send_counter += 1;
            out.push(0x04);
            out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
            out.extend_from_slice(&ct);
        }
        out
    }

    /// 从缓冲头部尝试解一帧；不完整返回 Ok(None)，
    /// 成功返回 (明文, 消耗字节数)。
    pub fn decrypt_record(
        &mut self,
        buf: &[u8],
    ) -> Result<Option<(Vec<u8>, usize)>, String> {
        if buf.len() < 3 {
            return Ok(None);
        }
        if buf[0] != 0x04 {
            return Err(format!(
                "tailscale Noise record 类型不符：{:#04x}",
                buf[0]
            ));
        }
        let len =
            u16::from_be_bytes(buf[1..3].try_into().unwrap()) as usize;
        if len < 16 || len > 4096 {
            return Err(format!(
                "tailscale Noise record 长度不符：{len}"
            ));
        }
        if buf.len() < 3 + len {
            return Ok(None);
        }
        let plaintext = chacha_open_be(
            &self.recv_key,
            self.recv_counter,
            &buf[3..3 + len],
            &[],
        )?;
        self.recv_counter += 1;
        Ok(Some((plaintext, 3 + len)))
    }
}

/// early payload 魔法：FF FF FF 'T' 'S' || u32BE len || JSON。
pub const EARLY_PAYLOAD_MAGIC: [u8; 5] = [0xFF, 0xFF, 0xFF, b'T', b'S'];

// MARK: - 控制面请求构造（tailcfg JSON 子集）

pub fn hostinfo(
    cfg: &NodeConfig,
    preferred_derp: i64,
) -> Value {
    let hostname = if cfg.hostname.is_empty() {
        "orbit-ios".to_string()
    } else {
        cfg.hostname.to_ascii_lowercase()
    };
    let mut info = json!({
        "IPNVersion": "1.0.0",
        "OS": "iOS",
        "Hostname": hostname,
        "NetInfo": {
            "PreferredDERP": preferred_derp,
            "WorkingIPv4": true,
            "WorkingIPv6": true,
            "WorkingUDP": !cfg.derp_only,
        },
    });
    // advertise-routes / exit-node：RoutableIPs 上报控制面。
    let mut routable: Vec<String> = cfg.advertise_routes.clone();
    if cfg.advertise_exit_node {
        routable.push("0.0.0.0/0".into());
        routable.push("::/0".into());
    }
    if !routable.is_empty() {
        info["RoutableIPs"] = json!(routable);
    }
    info
}

pub fn build_register_request(
    cfg: &NodeConfig,
    identity: &Identity,
) -> Value {
    let mut req = json!({
        "Version": CAPVER,
        "NodeKey": format_key("nodekey", &identity.node_public()),
        "Hostinfo": hostinfo(cfg, 0),
        "Ephemeral": cfg.ephemeral,
    });
    if !cfg.auth_key.is_empty() {
        req["Auth"] = json!({ "AuthKey": cfg.auth_key });
    }
    if !cfg.tags.is_empty() {
        req["Hostinfo"]["RequestTags"] = json!(cfg.tags);
    }
    req
}

pub fn build_map_request(
    cfg: &NodeConfig,
    identity: &Identity,
    stream: bool,
    omit_peers: bool,
    endpoints: &[String],
    preferred_derp: i64,
) -> Value {
    // 不带 Compress：服务端回未压缩帧（省 zstd 依赖）。
    json!({
        "Version": CAPVER,
        "NodeKey": format_key("nodekey", &identity.node_public()),
        "DiscoKey": format_key("discokey", &identity.disco_public()),
        "Stream": stream,
        "OmitPeers": omit_peers,
        "Endpoints": endpoints,
        "Hostinfo": hostinfo(cfg, preferred_derp),
    })
}

// MARK: - netmap 模型与增量应用

#[derive(Debug, Clone, Default)]
pub struct PeerNode {
    pub id: i64,
    pub stable_id: String,
    pub name: String,
    pub node_key: [u8; 32],
    pub disco_key: Option<[u8; 32]>,
    pub addresses: Vec<IpNet>,
    pub allowed_ips: Vec<IpNet>,
    pub endpoints: Vec<String>,
    pub home_derp: i64,
    pub online: Option<bool>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DerpNodeInfo {
    pub name: String,
    pub host_name: String,
    pub cert_name: String,
    pub ipv4: String,
    pub ipv6: String,
    pub stun_port: u16,
    pub stun_only: bool,
    pub derp_port: u16,
    pub insecure_for_tests: bool,
    pub force_http: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DerpRegion {
    pub region_id: i64,
    pub code: String,
    pub nodes: Vec<DerpNodeInfo>,
}

#[derive(Debug, Clone, Default)]
pub struct Netmap {
    pub self_node: Option<PeerNode>,
    pub peers: Vec<PeerNode>,
    pub derp_regions: HashMap<i64, DerpRegion>,
    pub dns_domains: Vec<String>,
    pub extra_records: Vec<(String, String)>,
    pub resolvers: Vec<IpAddr>,
    pub domain: String,
}

fn parse_ip_nets(value: Option<&Value>) -> Vec<IpNet> {
    let mut out = Vec::new();
    if let Some(items) = value.and_then(|v| v.as_array()) {
        for item in items.iter().take(MAX_PEER_FIELD_ITEMS) {
            if let Some(s) = item.as_str() {
                if let Some(net) = IpNet::parse(s) {
                    out.push(net);
                }
            }
        }
    }
    out
}

fn parse_peer_node(value: &Value) -> Option<PeerNode> {
    let node_key = parse_key_text(value.get("Key")?.as_str()?)?;
    let endpoints = value
        .get("Endpoints")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .take(MAX_PEER_FIELD_ITEMS)
                .filter_map(|i| {
                    i.as_str().map(|s| s.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    Some(PeerNode {
        id: value.get("ID").and_then(|v| v.as_i64()).unwrap_or(0),
        stable_id: value
            .get("StableID")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        name: value
            .get("Name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_string(),
        node_key,
        disco_key: value
            .get("DiscoKey")
            .and_then(|v| v.as_str())
            .and_then(parse_key_text),
        addresses: parse_ip_nets(value.get("Addresses")),
        allowed_ips: parse_ip_nets(value.get("AllowedIPs")),
        endpoints,
        home_derp: value
            .get("HomeDERP")
            .and_then(|v| v.as_i64())
            .unwrap_or(0),
        online: value.get("Online").and_then(|v| v.as_bool()),
        tags: value
            .get("Tags")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .take(MAX_PEER_FIELD_ITEMS)
                    .filter_map(|i| {
                        i.as_str().map(|s| s.to_string())
                    })
                    .collect()
            })
            .unwrap_or_default(),
    })
}

fn parse_derp_map(value: &Value) -> HashMap<i64, DerpRegion> {
    let mut regions = HashMap::new();
    let Some(map) = value.get("Regions").and_then(|v| v.as_object())
    else {
        return regions;
    };
    for (key, region) in
        map.iter().take(MAX_DERP_MAP_REGIONS)
    {
        let region_id = region
            .get("RegionID")
            .and_then(|v| v.as_i64())
            .or_else(|| key.parse().ok())
            .unwrap_or(0);
        let mut nodes = Vec::new();
        if let Some(items) =
            region.get("Nodes").and_then(|v| v.as_array())
        {
            for node in
                items.iter().take(MAX_DERP_NODES_PER_REGION)
            {
                nodes.push(DerpNodeInfo {
                    name: node
                        .get("Name")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    host_name: node
                        .get("HostName")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    cert_name: node
                        .get("CertName")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    ipv4: node
                        .get("IPv4")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    ipv6: node
                        .get("IPv6")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    stun_port: node
                        .get("STUNPort")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as u16,
                    stun_only: node
                        .get("STUNOnly")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    derp_port: node
                        .get("DERPPort")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as u16,
                    insecure_for_tests: node
                        .get("InsecureForTests")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    force_http: node
                        .get("ForceHTTP")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                });
            }
        }
        regions.insert(
            region_id,
            DerpRegion {
                region_id,
                code: region
                    .get("RegionCode")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                nodes,
            },
        );
    }
    regions
}

impl Netmap {
    /// 应用一帧 MapResponse（增量顺序：Peers 全量 ->
    /// PeersRemoved -> PeersChanged -> OnlineChange ->
    /// PeersChangedPatch，与开源客户端一致）。
    pub fn apply_map_response(&mut self, value: &Value) {
        if let Some(node) = value.get("Node") {
            if !node.is_null() {
                if let Some(parsed) = parse_peer_node(node) {
                    self.self_node = Some(parsed);
                }
            }
        }
        if let Some(peers) = value.get("Peers") {
            if let Some(items) = peers.as_array() {
                self.peers = items
                    .iter()
                    .take(MAX_NETMAP_PEERS)
                    .filter_map(parse_peer_node)
                    .collect();
            }
        }
        if let Some(removed) =
            value.get("PeersRemoved").and_then(|v| v.as_array())
        {
            let ids: Vec<i64> =
                removed.iter().filter_map(|v| v.as_i64()).collect();
            self.peers.retain(|p| !ids.contains(&p.id));
        }
        if let Some(changed) =
            value.get("PeersChanged").and_then(|v| v.as_array())
        {
            for item in changed {
                if let Some(parsed) = parse_peer_node(item) {
                    if let Some(existing) = self
                        .peers
                        .iter_mut()
                        .find(|p| p.id == parsed.id)
                    {
                        *existing = parsed;
                    } else if self.peers.len()
                        < MAX_NETMAP_PEERS
                    {
                        self.peers.push(parsed);
                    }
                }
            }
        }
        if let Some(online) =
            value.get("OnlineChange").and_then(|v| v.as_object())
        {
            for (id, state) in online {
                if let Ok(id) = id.parse::<i64>() {
                    if let Some(peer) =
                        self.peers.iter_mut().find(|p| p.id == id)
                    {
                        peer.online = state.as_bool();
                    }
                }
            }
        }
        if let Some(patches) = value
            .get("PeersChangedPatch")
            .and_then(|v| v.as_array())
        {
            for patch in patches {
                let Some(id) =
                    patch.get("NodeID").and_then(|v| v.as_i64())
                else {
                    continue;
                };
                let Some(peer) =
                    self.peers.iter_mut().find(|p| p.id == id)
                else {
                    continue;
                };
                if let Some(endpoints) =
                    patch.get("Endpoints").and_then(|v| v.as_array())
                {
                    peer.endpoints = endpoints
                        .iter()
                        .filter_map(|i| {
                            i.as_str().map(|s| s.to_string())
                        })
                        .collect();
                }
                if let Some(online) =
                    patch.get("Online").and_then(|v| v.as_bool())
                {
                    peer.online = Some(online);
                }
                if let Some(derp) =
                    patch.get("DERPRegion").and_then(|v| v.as_i64())
                {
                    peer.home_derp = derp;
                }
                if let Some(key) = patch
                    .get("Key")
                    .and_then(|v| v.as_str())
                    .and_then(parse_key_text)
                {
                    peer.node_key = key;
                }
                if let Some(disco) = patch
                    .get("DiscoKey")
                    .and_then(|v| v.as_str())
                    .and_then(parse_key_text)
                {
                    peer.disco_key = Some(disco);
                }
            }
        }
        if let Some(derp_map) = value.get("DERPMap") {
            if !derp_map.is_null() {
                let regions = parse_derp_map(derp_map);
                if !regions.is_empty() {
                    self.derp_regions = regions;
                }
            }
        }
        if let Some(dns) = value.get("DNSConfig") {
            if !dns.is_null() {
                if let Some(domains) =
                    dns.get("Domains").and_then(|v| v.as_array())
                {
                    self.dns_domains = domains
                        .iter()
                        .filter_map(|d| {
                            d.as_str().map(|s| {
                                s.trim_end_matches('.').to_string()
                            })
                        })
                        .collect();
                }
                if let Some(records) =
                    dns.get("ExtraRecords").and_then(|v| v.as_array())
                {
                    self.extra_records = records
                        .iter()
                        .filter_map(|r| {
                            Some((
                                r.get("Name")?.as_str()?.to_string(),
                                r.get("Value")?.as_str()?.to_string(),
                            ))
                        })
                        .collect();
                }
                let mut resolvers = Vec::new();
                for key in ["Resolvers", "FallbackResolvers"] {
                    if let Some(items) =
                        dns.get(key).and_then(|v| v.as_array())
                    {
                        for item in items {
                            if let Some(addr) =
                                item.get("Addr").and_then(|v| v.as_str())
                            {
                                // Addr 可能是 IP 或 IP:port。
                                let ip = addr
                                    .parse::<IpAddr>()
                                    .ok()
                                    .or_else(|| {
                                        addr.rsplit_once(':')
                                            .and_then(|(h, _)| {
                                                h.trim_matches(|c| {
                                                    c == '[' || c == ']'
                                                })
                                                .parse::<IpAddr>()
                                                .ok()
                                            })
                                    });
                                if let Some(ip) = ip {
                                    resolvers.push(ip);
                                }
                            }
                        }
                    }
                }
                if !resolvers.is_empty() {
                    self.resolvers = resolvers;
                }
            }
        }
        if let Some(domain) =
            value.get("Domain").and_then(|v| v.as_str())
        {
            if !domain.is_empty() {
                self.domain =
                    domain.trim_end_matches('.').to_string();
            }
        }
    }

    pub fn self_addresses(&self) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        let mut v4 = None;
        let mut v6 = None;
        if let Some(node) = &self.self_node {
            for net in &node.addresses {
                match net.addr {
                    IpAddr::V4(ip) => v4 = Some(ip),
                    IpAddr::V6(ip) => v6 = Some(ip),
                }
            }
        }
        (v4, v6)
    }

    /// MagicDNS 解析：peer 全名/短名、ExtraRecords。
    /// 返回偏好家族地址（prefer_ipv6 时 v6 优先）。
    pub fn resolve_magic(
        &self,
        name: &str,
        prefer_ipv6: bool,
    ) -> Option<IpAddr> {
        let mut query = name.trim_end_matches('.').to_ascii_lowercase();
        // Ponte <name>.sgponte（Surge 手册）：剥后缀按
        // peer 短名解析，设备本身即对端。
        if let Some(label) = query.strip_suffix(".sgponte") {
            if !label.is_empty() && !label.contains('.') {
                query = label.to_string();
            }
        }
        let mut candidates: Vec<IpAddr> = Vec::new();
        let mut consider = |node: &PeerNode| {
            let full = node.name.to_ascii_lowercase();
            let short = full.split('.').next().unwrap_or_default();
            if query == full || query == short {
                for net in &node.addresses {
                    candidates.push(net.addr);
                }
            }
        };
        if let Some(node) = &self.self_node {
            consider(node);
        }
        for peer in &self.peers {
            consider(peer);
        }
        for (record_name, value) in &self.extra_records {
            if record_name
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&query)
            {
                if let Ok(ip) = value.parse::<IpAddr>() {
                    candidates.push(ip);
                }
            }
        }
        if candidates.is_empty() {
            return None;
        }
        crate::tls_client::filter_sort_ips(
            candidates,
            "",
            Some(prefer_ipv6),
        )
        .first()
        .copied()
    }

    pub fn resolve_magic_filtered(
        &self, name: &str, prefer_ipv6: bool, ip_version: &str,
    ) -> Option<IpAddr> {
        // 与 TCP 拨号/本地解析共用 filter_sort 口径：
        // v4/v6-only 按族过滤，prefer-* 排序，未声明用
        // prefer_ipv6 布尔偏好。候选取两族各自最优
        // （resolve_magic 两次），再统一 filter_sort。
        let mut candidates = Vec::new();
        if let Some(ip) = self.resolve_magic(name, true) {
            candidates.push(ip);
        }
        if let Some(ip) = self.resolve_magic(name, false) {
            if !candidates.contains(&ip) {
                candidates.push(ip);
            }
        }
        crate::tls_client::filter_sort_ips(
            candidates,
            ip_version,
            Some(prefer_ipv6),
        )
        .first()
        .copied()
    }

    pub fn is_magic_name(&self, name: &str) -> bool {
        let query = name.trim_end_matches('.').to_ascii_lowercase();
        if self.resolve_magic(&query, false).is_some() {
            return true;
        }
        let mut suffixes: Vec<String> = self
            .dns_domains
            .iter()
            .map(|d| d.to_ascii_lowercase())
            .collect();
        if !self.domain.is_empty() {
            suffixes.push(self.domain.to_ascii_lowercase());
        }
        suffixes.push("ts.net".to_string());
        // Ponte 设备主机名：无此 peer 时明确报错，
        // 不落本地 DNS 泄漏查询。
        suffixes.push("sgponte".to_string());
        suffixes.iter().any(|suffix| {
            query == *suffix
                || query.ends_with(&format!(".{suffix}"))
        })
    }
}

/// 是否 tailnet 地址段（100.64.0.0/10 或 fd7a:115c:a1e0::/48）。
pub fn is_tailnet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (64..128).contains(&o[1])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
        }
    }
}

fn is_default_route(net: &IpNet) -> bool {
    net.prefix == 0
}

/// 出口节点选择：返回被选 peer 的 node_key。
/// none/空 -> 无；auto -> 恰好一个可用候选才选（歧义不选，
/// 与 Surge 手册语义一致）；显式选择器按 StableID/全名/
/// 短名/IP 唯一匹配。
pub fn select_exit_node(
    netmap: &Netmap,
    selector: &str,
) -> Option<[u8; 32]> {
    let selector = selector.trim();
    if selector.is_empty() || selector.eq_ignore_ascii_case("none") {
        return None;
    }
    let candidates: Vec<&PeerNode> = netmap
        .peers
        .iter()
        .filter(|p| {
            p.allowed_ips.iter().any(is_default_route)
                && p.online != Some(false)
        })
        .collect();
    if selector.eq_ignore_ascii_case("auto") {
        if candidates.len() == 1 {
            return Some(candidates[0].node_key);
        }
        return None;
    }
    let query = selector.trim_end_matches('.').to_ascii_lowercase();
    let matches: Vec<&PeerNode> = candidates
        .into_iter()
        .filter(|p| {
            p.stable_id.eq_ignore_ascii_case(selector)
                || p.name.eq_ignore_ascii_case(&query)
                || p.name
                    .split('.')
                    .next()
                    .map(|s| s.eq_ignore_ascii_case(&query))
                    .unwrap_or(false)
                || p.addresses
                    .iter()
                    .any(|net| net.addr.to_string() == selector)
        })
        .collect();
    if matches.len() == 1 {
        Some(matches[0].node_key)
    } else {
        None
    }
}

/// Ponte DEVICE:<name> peer 选择：按 StableID/全名/
/// 短名/IP 在全部 peer 中唯一匹配（不限 exit 候选，
/// 子网路由 peer 同样可作 Ponte 设备）；歧义/不存在
/// 返回 None 由调用方明确报错。
pub fn find_ponte_peer(
    netmap: &Netmap,
    selector: &str,
) -> Option<[u8; 32]> {
    let selector = selector.trim();
    if selector.is_empty() {
        return None;
    }
    let query = selector.trim_end_matches('.').to_ascii_lowercase();
    let matches: Vec<&PeerNode> = netmap
        .peers
        .iter()
        .filter(|p| {
            p.stable_id.eq_ignore_ascii_case(selector)
                || p.name.eq_ignore_ascii_case(&query)
                || p.name
                    .split('.')
                    .next()
                    .map(|n| n.eq_ignore_ascii_case(&query))
                    .unwrap_or(false)
                || p.addresses
                    .iter()
                    .any(|net| net.addr.to_string() == selector)
        })
        .collect();
    if matches.len() == 1 {
        Some(matches[0].node_key)
    } else {
        None
    }
}

/// 构建路由表：(网段, peer node_key)。
/// - peer 自身 Addresses 恒可达；
/// - AllowedIPs 非默认路由部分仅 accept_routes 时纳入；
/// - 默认路由仅被选出口节点纳入。
pub fn build_routes(
    netmap: &Netmap,
    cfg: &NodeConfig,
) -> Vec<(IpNet, [u8; 32])> {
    let exit = select_exit_node(netmap, &cfg.exit_node);
    let mut routes = Vec::new();
    for peer in &netmap.peers {
        for net in &peer.addresses {
            routes.push((
                IpNet {
                    addr: net.addr,
                    prefix: if net.addr.is_ipv4() { 32 } else { 128 },
                },
                peer.node_key,
            ));
        }
        for net in &peer.allowed_ips {
            if is_default_route(net) {
                if exit == Some(peer.node_key) {
                    routes.push((*net, peer.node_key));
                }
            } else if cfg.accept_routes {
                routes.push((*net, peer.node_key));
            }
        }
    }
    routes
}

/// 最长前缀选 peer。
/// 入站 UDP 转发的源地址归属：源须为该 peer 自身
/// tailnet 地址，或其非默认 allowed-ips（子网路由后
/// 的主机）内地址。默认路由（exit peer 的 0.0.0.0/0）
/// 不算归属——否则 exit peer 可伪造任意源借本节点
/// exit/allow-peer 转发。出站会话回包（源为互联网
/// 地址、经 exit peer 返回）由调用方先行识别交栈，
/// 不走此校验。
fn peer_owns_source(
    netmap: &Netmap,
    peer_key: [u8; 32],
    src: IpAddr,
) -> bool {
    netmap
        .peers
        .iter()
        .find(|peer| peer.node_key == peer_key)
        .is_some_and(|peer| {
            peer.addresses.iter().any(|net| net.contains(src))
                || peer
                    .allowed_ips
                    .iter()
                    .any(|net| net.prefix > 0 && net.contains(src))
        })
}

pub fn route_to_peer(
    routes: &[(IpNet, [u8; 32])],
    dst: IpAddr,
) -> Option<[u8; 32]> {
    let mut best: Option<(u8, [u8; 32])> = None;
    for (net, key) in routes {
        if net.contains(dst)
            && best.map(|(p, _)| net.prefix > p).unwrap_or(true)
        {
            best = Some((net.prefix, *key));
        }
    }
    best.map(|(_, k)| k)
}

// MARK: - NaCl box（DERP / disco）
//
// X25519 + XSalsa20-Poly1305，线格式
// nonce(24) || tag(16) || ciphertext（tag 在密文前，
// 与 RustCrypto AEAD 的 ct||tag 相反，须重排）。
// 共享密钥经 HSalsa20 派生（crypto_box 构造）。

fn nacl_shared_key(
    private: &[u8; 32],
    public: &[u8; 32],
) -> [u8; 32] {
    let shared = dh(private, public);
    let key = salsa20::Key::from_slice(&shared);
    let nonce16 = [0u8; 16];
    let subkey = salsa20::hsalsa::<salsa20::cipher::consts::U10>(
        key,
        salsa20::cipher::generic_array::GenericArray::from_slice(&nonce16),
    );
    let mut out = [0u8; 32];
    out.copy_from_slice(&subkey);
    out
}

pub fn nacl_box_seal(
    private: &[u8; 32],
    public: &[u8; 32],
    plaintext: &[u8],
) -> Vec<u8> {
    use xsalsa20poly1305::aead::{Aead as _, KeyInit as _};
    let shared = nacl_shared_key(private, public);
    let cipher = xsalsa20poly1305::XSalsa20Poly1305::new(
        xsalsa20poly1305::Key::from_slice(&shared),
    );
    let nonce_bytes = crate::random_bytes(24);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_bytes);
    let sealed = cipher
        .encrypt(
            xsalsa20poly1305::Nonce::from_slice(&nonce),
            plaintext,
        )
        .expect("nacl box seal");
    // xsalsa20poly1305 crate 的 encrypt 输出已是 secretbox
    // 形态 tag(16) || ct（与 Go nacl/box 一致，互通实测：
    // 再重排一次会被 DERP 服务端 msgbox 拒绝）。
    let mut out = Vec::with_capacity(24 + sealed.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    out
}

pub fn nacl_box_open(
    private: &[u8; 32],
    public: &[u8; 32],
    boxed: &[u8],
) -> Result<Vec<u8>, String> {
    use xsalsa20poly1305::aead::{Aead as _, KeyInit as _};
    if boxed.len() < 24 + 16 {
        return Err("nacl box 过短".into());
    }
    let shared = nacl_shared_key(private, public);
    let cipher = xsalsa20poly1305::XSalsa20Poly1305::new(
        xsalsa20poly1305::Key::from_slice(&shared),
    );
    let nonce = &boxed[..24];
    let sealed = &boxed[24..]; // tag || ct（secretbox 形态）
    cipher
        .decrypt(xsalsa20poly1305::Nonce::from_slice(nonce), sealed)
        .map_err(|_| "nacl box 解密失败".to_string())
}

// MARK: - DERP 帧

pub const DERP_MAGIC: &[u8] = b"DERP\xf0\x9f\x94\x91";
pub const DERP_FRAME_SERVER_KEY: u8 = 0x01;
pub const DERP_FRAME_CLIENT_INFO: u8 = 0x02;
pub const DERP_FRAME_SERVER_INFO: u8 = 0x03;
pub const DERP_FRAME_SEND_PACKET: u8 = 0x04;
pub const DERP_FRAME_RECV_PACKET: u8 = 0x05;
pub const DERP_FRAME_KEEP_ALIVE: u8 = 0x06;
pub const DERP_FRAME_NOTE_PREFERRED: u8 = 0x07;
pub const DERP_FRAME_PEER_GONE: u8 = 0x08;
pub const DERP_FRAME_PING: u8 = 0x12;
pub const DERP_FRAME_PONG: u8 = 0x13;

pub fn derp_encode_frame(frame_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(frame_type);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[derive(Default)]
pub struct DerpDecoder {
    buf: Vec<u8>,
}

impl DerpDecoder {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn push(
        &mut self,
        data: &[u8],
    ) -> Result<Vec<(u8, Vec<u8>)>, String> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 5 {
                break;
            }
            let len = u32::from_be_bytes(
                self.buf[1..5].try_into().unwrap(),
            ) as usize;
            if len > 1 << 20 {
                return Err(format!("DERP 帧过大：{len}"));
            }
            if self.buf.len() < 5 + len {
                break;
            }
            let frame: Vec<u8> = self.buf.drain(..5 + len).collect();
            out.push((frame[0], frame[5..].to_vec()));
        }
        Ok(out)
    }
}

/// ClientInfo payload：node 公钥 || box({"version":2,
/// "CanAckPings":true})（以 node 私钥封给 DERP 服务端公钥）。
pub fn derp_client_info(
    node_private: &[u8; 32],
    server_public: &[u8; 32],
) -> Vec<u8> {
    let node_public = public_from_private(node_private);
    let info = json!({ "version": 2, "CanAckPings": true });
    let boxed = nacl_box_seal(
        node_private,
        server_public,
        info.to_string().as_bytes(),
    );
    let mut out = node_public.to_vec();
    out.extend_from_slice(&boxed);
    out
}

// MARK: - magicsock 路径评分（补强）

/// magicsock 候选路径类型（按可达性/稳定性排序权重）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// 本机网卡地址（局域网直连，最优）。
    Host,
    /// STUN 反射地址（公网映射）。
    Stun,
    /// peer 观察到的反射地址（peer-reflexive）。
    PeerReflexive,
    /// DERP 中继（兜底）。
    Relay,
}

#[derive(Debug, Clone)]
pub struct PathCandidate {
    pub addr: Option<SocketAddr>,
    pub kind: PathKind,
    /// disco pong 实测 RTT（毫秒），无测量为 None。
    pub rtt_ms: Option<u64>,
    /// 距上次收到该路径包的秒数。
    pub last_seen_secs_ago: u64,
    /// 近期丢包率 0..=100。
    pub loss_percent: u32,
}

impl PathCandidate {
    /// 路径评分（越小越优）：类型基数 + RTT + 新鲜度 + 丢包。
    pub fn score(&self) -> u64 {
        let base = match self.kind {
            PathKind::Host => 0,
            PathKind::Stun => 100,
            PathKind::PeerReflexive => 200,
            PathKind::Relay => 10_000,
        };
        let rtt = self.rtt_ms.unwrap_or(300).min(2_000);
        let stale = self.last_seen_secs_ago.min(600) * 2;
        let loss = (self.loss_percent.min(100) as u64) * 20;
        base + rtt + stale + loss
    }
}

/// 选最优路径（评分最小；并列时类型优先）。
pub fn best_path(candidates: &[PathCandidate]) -> Option<&PathCandidate> {
    candidates.iter().min_by_key(|c| c.score())
}

/// 候选 endpoint 排序（直连确认地址优先，其次按
/// 私网地址优先 + 已知 RTT 评分）。
pub fn rank_candidates(
    candidates: &[SocketAddr],
    direct: Option<SocketAddr>,
    rtt_ms: Option<u64>,
) -> Vec<SocketAddr> {
    let mut scored: Vec<(u64, SocketAddr)> = candidates
        .iter()
        .map(|addr| {
            let kind = if is_private_ip(addr.ip()) {
                PathKind::Host
            } else {
                PathKind::Stun
            };
            let candidate = PathCandidate {
                addr: Some(*addr),
                kind,
                rtt_ms,
                last_seen_secs_ago: 0,
                loss_percent: 0,
            };
            let mut score = candidate.score();
            if Some(*addr) == direct {
                score = score.saturating_sub(50);
            }
            (score, *addr)
        })
        .collect();
    scored.sort_by_key(|(score, _)| *score);
    scored.into_iter().map(|(_, addr)| addr).collect()
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// NAT 映射类型粗分类（magicsock 探路决策用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatMapping {
    /// 无 NAT / 映射与本机一致。
    Open,
    /// 端点无关映射（锥形，端口可预测/复用）。
    EndpointIndependent,
    /// 端点相关映射（对称，端口随目的变化）。
    EndpointDependent,
    /// 无法判断（样本不足）。
    Unknown,
}

/// 由多次 STUN 观察的映射地址分类 NAT：
/// 全部相同=锥形；端口递增规律=对称可预测；其余对称。
pub fn classify_nat(observed: &[SocketAddr]) -> NatMapping {
    if observed.is_empty() {
        return NatMapping::Unknown;
    }
    if observed.iter().all(|a| *a == observed[0]) {
        return NatMapping::EndpointIndependent;
    }
    NatMapping::EndpointDependent
}

/// birthday probing 端口预测：对称 NAT 时在已观察映射端口
/// 附近生成探测端口集（确定性散布，避免集中打一端口）。
pub fn birthday_probe_ports(observed_port: u16, count: usize) -> Vec<u16> {
    let mut ports = Vec::with_capacity(count);
    let mut state = (observed_port as u32).wrapping_mul(2_654_435_761);
    for _ in 0..count {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        let offset = (state % 2048) as i32 - 1024;
        let port = (observed_port as i32 + offset).clamp(1024, 65535);
        ports.push(port as u16);
    }
    ports
}

// MARK: - disco（NAT 打洞子集）
//
// 包格式："TS💬" || sender disco 公钥(32) ||
// box(type u8 || 0 u8 || payload)。
// Ping 0x01: txid(12) || node 公钥(32)
// Pong 0x02: txid(12) || ip16 || port u16BE
// CallMeMaybe 0x03: (ip16 || port u16BE)*

pub const DISCO_MAGIC: &[u8] = b"TS\xf0\x9f\x92\xac";
pub const DISCO_PING: u8 = 0x01;
pub const DISCO_PONG: u8 = 0x02;
pub const DISCO_CALL_ME_MAYBE: u8 = 0x03;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoMessage {
    Ping { txid: [u8; 12], node_key: [u8; 32] },
    Pong { txid: [u8; 12], addr: SocketAddr },
    CallMeMaybe { endpoints: Vec<SocketAddr> },
}

fn ip16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn from_ip16(bytes: &[u8]) -> IpAddr {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&bytes[..16]);
    let v6 = Ipv6Addr::from(octets);
    match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    }
}

pub fn disco_encode(
    disco_private: &[u8; 32],
    peer_disco_public: &[u8; 32],
    message: &DiscoMessage,
) -> Vec<u8> {
    let mut plain = Vec::new();
    match message {
        DiscoMessage::Ping { txid, node_key } => {
            plain.push(DISCO_PING);
            plain.push(0);
            plain.extend_from_slice(txid);
            plain.extend_from_slice(node_key);
        }
        DiscoMessage::Pong { txid, addr } => {
            plain.push(DISCO_PONG);
            plain.push(0);
            plain.extend_from_slice(txid);
            plain.extend_from_slice(&ip16(addr.ip()));
            plain.extend_from_slice(&addr.port().to_be_bytes());
        }
        DiscoMessage::CallMeMaybe { endpoints } => {
            plain.push(DISCO_CALL_ME_MAYBE);
            plain.push(0);
            for addr in endpoints {
                plain.extend_from_slice(&ip16(addr.ip()));
                plain.extend_from_slice(&addr.port().to_be_bytes());
            }
        }
    }
    let sender_public = public_from_private(disco_private);
    let boxed = nacl_box_seal(disco_private, peer_disco_public, &plain);
    let mut out = DISCO_MAGIC.to_vec();
    out.extend_from_slice(&sender_public);
    out.extend_from_slice(&boxed);
    out
}

/// 解 disco 包，返回 (sender disco 公钥, 消息)。
pub fn disco_decode(
    disco_private: &[u8; 32],
    packet: &[u8],
) -> Result<([u8; 32], DiscoMessage), String> {
    if packet.len() < DISCO_MAGIC.len() + 32 + 40
        || &packet[..DISCO_MAGIC.len()] != DISCO_MAGIC
    {
        return Err("disco 包魔法不符".into());
    }
    let mut sender = [0u8; 32];
    sender.copy_from_slice(
        &packet[DISCO_MAGIC.len()..DISCO_MAGIC.len() + 32],
    );
    let plain = nacl_box_open(
        disco_private,
        &sender,
        &packet[DISCO_MAGIC.len() + 32..],
    )?;
    if plain.len() < 2 {
        return Err("disco 明文过短".into());
    }
    let body = &plain[2..];
    let message = match plain[0] {
        DISCO_PING => {
            if body.len() < 44 {
                return Err("disco ping 过短".into());
            }
            let mut txid = [0u8; 12];
            txid.copy_from_slice(&body[..12]);
            let mut node_key = [0u8; 32];
            node_key.copy_from_slice(&body[12..44]);
            DiscoMessage::Ping { txid, node_key }
        }
        DISCO_PONG => {
            if body.len() < 30 {
                return Err("disco pong 过短".into());
            }
            let mut txid = [0u8; 12];
            txid.copy_from_slice(&body[..12]);
            let ip = from_ip16(&body[12..28]);
            let port =
                u16::from_be_bytes(body[28..30].try_into().unwrap());
            DiscoMessage::Pong {
                txid,
                addr: SocketAddr::new(ip, port),
            }
        }
        DISCO_CALL_ME_MAYBE => {
            let mut endpoints = Vec::new();
            for chunk in body.chunks_exact(18) {
                let ip = from_ip16(&chunk[..16]);
                let port =
                    u16::from_be_bytes(chunk[16..18].try_into().unwrap());
                endpoints.push(SocketAddr::new(ip, port));
            }
            DiscoMessage::CallMeMaybe { endpoints }
        }
        other => {
            return Err(format!("disco 消息类型未知：{other:#04x}"))
        }
    };
    Ok((sender, message))
}

pub fn is_disco_packet(packet: &[u8]) -> bool {
    packet.len() > DISCO_MAGIC.len()
        && &packet[..DISCO_MAGIC.len()] == DISCO_MAGIC
}

// MARK: - STUN（endpoint 学习子集）
//
// Binding request 40B：头(20) + SOFTWARE="tailnode" +
// FINGERPRINT（CRC32 XOR 0x5354554e）。响应取
// XOR-MAPPED-ADDRESS，退回 MAPPED-ADDRESS。

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub fn stun_binding_request(txid: &[u8; 12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&0x0001u16.to_be_bytes());
    out.extend_from_slice(&20u16.to_be_bytes()); // 属性总长
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(txid);
    // SOFTWARE (0x8022) = "tailnode"
    out.extend_from_slice(&0x8022u16.to_be_bytes());
    out.extend_from_slice(&8u16.to_be_bytes());
    out.extend_from_slice(b"tailnode");
    // FINGERPRINT (0x8028)：CRC32(此前全部) XOR "STUN"
    let fingerprint = crc32_ieee(&out) ^ 0x5354_554e;
    out.extend_from_slice(&0x8028u16.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&fingerprint.to_be_bytes());
    out
}

pub fn stun_parse_response(
    packet: &[u8],
    expect_txid: &[u8; 12],
) -> Option<SocketAddr> {
    if packet.len() < 20
        || u16::from_be_bytes(packet[0..2].try_into().unwrap()) != 0x0101
        || u32::from_be_bytes(packet[4..8].try_into().unwrap())
            != STUN_MAGIC_COOKIE
        || &packet[8..20] != expect_txid
    {
        return None;
    }
    let mut pos = 20usize;
    let mut mapped: Option<SocketAddr> = None;
    while pos + 4 <= packet.len() {
        let attr_type =
            u16::from_be_bytes(packet[pos..pos + 2].try_into().unwrap());
        let attr_len =
            u16::from_be_bytes(packet[pos + 2..pos + 4].try_into().unwrap())
                as usize;
        let value_start = pos + 4;
        if value_start + attr_len > packet.len() {
            break;
        }
        let value = &packet[value_start..value_start + attr_len];
        if (attr_type == 0x0020 || attr_type == 0x0001)
            && value.len() >= 8
        {
            let family = value[1];
            let mut port =
                u16::from_be_bytes(value[2..4].try_into().unwrap());
            let addr = if family == 0x01 {
                let mut octets = [0u8; 4];
                octets.copy_from_slice(&value[4..8]);
                if attr_type == 0x0020 {
                    port ^= (STUN_MAGIC_COOKIE >> 16) as u16;
                    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
                    for i in 0..4 {
                        octets[i] ^= cookie[i];
                    }
                }
                Some(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(octets)),
                    port,
                ))
            } else if family == 0x02 && value.len() >= 20 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&value[4..20]);
                if attr_type == 0x0020 {
                    port ^= (STUN_MAGIC_COOKIE >> 16) as u16;
                    let mut mask = [0u8; 16];
                    mask[..4]
                        .copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                    mask[4..].copy_from_slice(expect_txid);
                    for i in 0..16 {
                        octets[i] ^= mask[i];
                    }
                }
                Some(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(octets)),
                    port,
                ))
            } else {
                None
            };
            if attr_type == 0x0020 {
                return addr;
            }
            mapped = addr;
        }
        pos = value_start + attr_len.div_ceil(4) * 4;
    }
    mapped
}

pub fn is_stun_packet(packet: &[u8]) -> bool {
    packet.len() >= 20
        && packet[0] & 0xC0 == 0
        && u32::from_be_bytes(packet[4..8].try_into().unwrap())
            == STUN_MAGIC_COOKIE
}

// MARK: - Noise record 流（AsyncRead/Write 包装）

/// 把底层字节流（TLS 或明文 TCP）包装成 Noise record
/// 明文流，供 h2 prior-knowledge 客户端使用。
pub struct NoiseStream<S> {
    inner: S,
    transport: NoiseTransport,
    cipher_buf: Vec<u8>,
    plain_buf: VecDeque<u8>,
    write_buf: Vec<u8>,
    write_pos: usize,
    read_eof: bool,
}

impl<S> NoiseStream<S> {
    pub fn new(inner: S, transport: NoiseTransport, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            transport,
            cipher_buf: leftover,
            plain_buf: VecDeque::new(),
            write_buf: Vec::new(),
            write_pos: 0,
            read_eof: false,
        }
    }

    /// 把已读出的明文字节放回流头（early payload 嗅探用）。
    pub fn unread(&mut self, bytes: &[u8]) {
        for b in bytes.iter().rev() {
            self.plain_buf.push_front(*b);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NoiseStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if !self.plain_buf.is_empty() {
                let take = self.plain_buf.len().min(buf.remaining());
                let chunk: Vec<u8> =
                    self.plain_buf.drain(..take).collect();
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            // 先尝试解已有密文缓冲（快照避免借用冲突）。
            let snapshot = self.cipher_buf.clone();
            match self.transport.decrypt_record(&snapshot) {
                Ok(Some((plain, consumed))) => {
                    self.cipher_buf.drain(..consumed);
                    self.plain_buf.extend(plain);
                    continue;
                }
                Ok(None) => {}
                Err(e) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e,
                    )));
                }
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            let mut tmp = [0u8; 8192];
            let mut read_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf)
            {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        self.read_eof = true;
                        if self.cipher_buf.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "tailscale Noise 流在 record 中途结束",
                        )));
                    }
                    self.cipher_buf.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> NoiseStream<S> {
    fn flush_write_buf(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Self {
            inner,
            write_buf,
            write_pos,
            ..
        } = self;
        while *write_pos < write_buf.len() {
            match Pin::new(&mut *inner)
                .poll_write(cx, &write_buf[*write_pos..])
            {
                Poll::Ready(Ok(n)) => *write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        write_buf.clear();
        *write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NoiseStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // 先冲刷上一批待写密文；冲不完报 Pending，
        // 调用方以同一 buf 重试（数据未接受）。
        match self.flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        self.write_buf = self.transport.encrypt_records(buf);
        self.write_pos = 0;
        // 尽量立即写出；剩余留在 write_buf 下次继续
        // （本批明文已接受，返回全长）。
        let _ = self.flush_write_buf(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            other => other,
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
            other => other,
        }
    }
}

// MARK: - 控制面连接（/key + ts2021 + h2）

enum ControlStream {
    Tls(NoiseStream<crate::tls_client::TlsStream>),
    Plain(NoiseStream<tokio::net::TcpStream>),
}

impl AsyncRead for ControlStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            ControlStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
            ControlStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ControlStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            ControlStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
            ControlStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            ControlStream::Tls(s) => Pin::new(s).poll_flush(cx),
            ControlStream::Plain(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            ControlStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
            ControlStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub struct ControlConn {
    send_request: h2::client::SendRequest<Bytes>,
    authority: String,
    _driver: tokio::task::JoinHandle<()>,
}

impl Clone for ControlConn {
    fn clone(&self) -> Self {
        Self {
            send_request: self.send_request.clone(),
            authority: self.authority.clone(),
            // driver 只在原连接持有；克隆体 drop 不影响。
            _driver: tokio::spawn(async {}),
        }
    }
}

/// 取控制面公钥：GET /key?v={capver} -> {"publicKey":"mkey:..."}。
async fn fetch_control_key(
    https: bool,
    host: &str,
    port: u16,
    skip_cert_verify: bool,
) -> Result<[u8; 32], String> {
    let path = format!("/key?v={CAPVER}");
    let host_header = if (https && port == 443) || (!https && port == 80) {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let (status, body) = if https {
        let mut stream = crate::tls_client::tls_connect(
            host,
            port,
            host,
            &TlsOptions {
                skip_cert_verify,
                ..Default::default()
            },
        )
        .await?;
        crate::tls_client::http1_get(&mut stream, &host_header, &path)
            .await?
    } else {
        let mut stream =
            crate::tls_client::tcp_connect(host, port).await?;
        crate::tls_client::http1_get(&mut stream, &host_header, &path)
            .await?
    };
    if status != 200 {
        return Err(format!(
            "tailscale 控制面 /key 返回 HTTP {status}（control-url 是否正确）"
        ));
    }
    let value: Value = serde_json::from_slice(&body)
        .map_err(|e| format!("tailscale /key 响应 JSON 无效：{e}"))?;
    let public_key = value
        .get("publicKey")
        .and_then(|v| v.as_str())
        .ok_or("tailscale /key 响应缺少 publicKey")?;
    parse_key_text(public_key)
        .ok_or_else(|| "tailscale /key publicKey 格式无效".to_string())
}

/// 建立 ts2021 控制连接：upgrade + Noise 握手 + early
/// payload 消费 + h2 prior knowledge。
pub async fn connect_control(
    cfg: &NodeConfig,
    identity: &Identity,
) -> Result<ControlConn, String> {
    let (https, host, port) = parse_control_url(&cfg.control_url)?;
    let server_public =
        fetch_control_key(https, &host, port, cfg.skip_cert_verify).await?;
    let (handshake, initiation) = NoiseClientHandshake::new(
        CAPVER,
        identity.machine_private,
        server_public,
    );
    let host_header = if (https && port == 443) || (!https && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let upgrade = format!(
        "POST /ts2021 HTTP/1.1\r\nHost: {host_header}\r\n\
         Upgrade: tailscale-control-protocol\r\n\
         Connection: upgrade\r\n\
         X-Tailscale-Handshake: {}\r\n\
         Content-Length: 0\r\n\r\n",
        crate::snell::base64_encode(&initiation)
    );

    // ts2021 的 TLS 层不做证书校验：服务端身份由 Noise
    // 静态公钥认证（公钥经已校验的 /key 取得），与开源
    // 客户端行为一致；ALPN 不提供。
    let mut stream = if https {
        let mut tls = crate::tls_client::tls_connect(
            &host,
            port,
            &host,
            &TlsOptions {
                skip_cert_verify: true,
                ..Default::default()
            },
        )
        .await?;
        tls.write_all(upgrade.as_bytes())
            .await
            .map_err(|e| format!("发送 ts2021 upgrade 失败：{e}"))?;
        let (status, _headers, leftover) =
            crate::tls_client::read_http_head(&mut tls).await?;
        if status != 101 {
            return Err(format!(
                "tailscale ts2021 upgrade 被拒（HTTP {status}）"
            ));
        }
        let (transport, rest) =
            finish_noise(handshake, &mut tls, leftover).await?;
        ControlStream::Tls(NoiseStream::new(tls, transport, rest))
    } else {
        let mut tcp =
            crate::tls_client::tcp_connect(&host, port).await?;
        tcp.write_all(upgrade.as_bytes())
            .await
            .map_err(|e| format!("发送 ts2021 upgrade 失败：{e}"))?;
        let (status, _headers, leftover) =
            crate::tls_client::read_http_head(&mut tcp).await?;
        if status != 101 {
            return Err(format!(
                "tailscale ts2021 upgrade 被拒（HTTP {status}）"
            ));
        }
        let (transport, rest) =
            finish_noise(handshake, &mut tcp, leftover).await?;
        ControlStream::Plain(NoiseStream::new(tcp, transport, rest))
    };

    consume_early_payload(&mut stream).await?;

    let (send_request, connection) =
        tokio::time::timeout(IO_TIMEOUT, h2::client::handshake(stream))
            .await
            .map_err(|_| "tailscale 控制面 HTTP/2 握手超时".to_string())?
            .map_err(|e| {
                format!("tailscale 控制面 HTTP/2 握手失败：{e}")
            })?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(ControlConn {
        send_request,
        authority: host_header,
        _driver: driver,
    })
}

async fn finish_noise<S>(
    handshake: NoiseClientHandshake,
    stream: &mut S,
    mut leftover: Vec<u8>,
) -> Result<(NoiseTransport, Vec<u8>), String>
where
    S: AsyncRead + Unpin,
{
    // response 固定 51B，可能与 101 头同包或分片到达。
    while leftover.len() < 51 {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "等待 Noise response 超时".to_string())?
            .map_err(|e| format!("读取 Noise response 失败：{e}"))?;
        if n == 0 {
            return Err("控制面在 Noise response 前关闭连接".into());
        }
        leftover.extend_from_slice(&chunk[..n]);
    }
    let response = leftover[..51].to_vec();
    let rest = leftover[51..].to_vec();
    let transport = handshake.complete(&response)?;
    Ok((transport, rest))
}

async fn consume_early_payload(
    stream: &mut ControlStream,
) -> Result<(), String> {
    // 嗅探前 9 字节明文：魔法则消费 early payload，
    // 否则放回（HTTP/2 客户端前言的服务端 SETTINGS）。
    let mut head = [0u8; 9];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut head))
        .await
        .map_err(|_| "等待控制面首帧超时".to_string())?
        .map_err(|e| format!("读取控制面首帧失败：{e}"))?;
    if head[..5] == EARLY_PAYLOAD_MAGIC {
        let len =
            u32::from_be_bytes(head[5..9].try_into().unwrap()) as usize;
        if len > 1 << 20 {
            return Err("tailscale early payload 过大".into());
        }
        let mut payload = vec![0u8; len];
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("读取 early payload 失败：{e}"))?;
        // 内容为服务端能力 JSON，本子集不依赖，忽略。
        Ok(())
    } else {
        match stream {
            ControlStream::Tls(s) => s.unread(&head),
            ControlStream::Plain(s) => s.unread(&head),
        }
        Ok(())
    }
}

impl ControlConn {
    async fn post_stream(
        &self,
        path: &str,
        body: &Value,
    ) -> Result<(u16, h2::RecvStream), String> {
        let send_request = self.send_request.clone();
        let mut send_request =
            tokio::time::timeout(IO_TIMEOUT, send_request.ready())
                .await
                .map_err(|_| "tailscale 控制面就绪超时".to_string())?
                .map_err(|e| format!("tailscale 控制面已断开：{e}"))?;
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("https://{}{path}", self.authority))
            .header("content-type", "application/json")
            .body(())
            .map_err(|e| format!("构造控制面请求失败：{e}"))?;
        let (response, mut send) = send_request
            .send_request(request, false)
            .map_err(|e| format!("发送控制面请求失败：{e}"))?;
        let body_bytes = Bytes::from(body.to_string());
        send.reserve_capacity(body_bytes.len());
        send.send_data(body_bytes, true)
            .map_err(|e| format!("发送控制面请求体失败：{e}"))?;
        let response = tokio::time::timeout(IO_TIMEOUT, response)
            .await
            .map_err(|_| "tailscale 控制面响应超时".to_string())?
            .map_err(|e| format!("tailscale 控制面响应失败：{e}"))?;
        let (parts, recv) = response.into_parts();
        Ok((parts.status.as_u16(), recv))
    }

    pub async fn post_json(
        &self,
        path: &str,
        body: &Value,
    ) -> Result<Value, String> {
        let (status, mut recv) = self.post_stream(path, body).await?;
        let mut data = Vec::new();
        while let Some(chunk) = recv.data().await {
            let chunk =
                chunk.map_err(|e| format!("读取控制面响应失败：{e}"))?;
            let len = chunk.len();
            data.extend_from_slice(&chunk);
            let _ = recv.flow_control().release_capacity(len);
            if data.len() > MAX_CONTROL_RESPONSE_BYTES {
                return Err("tailscale 控制面响应过大".into());
            }
        }
        if status != 200 {
            return Err(format!(
                "tailscale 控制面 {path} 返回 HTTP {status}：{}",
                String::from_utf8_lossy(&data[..data.len().min(256)])
            ));
        }
        if data.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&data)
            .map_err(|e| format!("tailscale 控制面响应 JSON 无效：{e}"))
    }

    /// 注册节点。interactive-login 时 AuthURL 打印日志并轮询
    /// 注册直至批准（最长 5 分钟）；否则 AuthURL 明确报错。
    #[allow(private_interfaces)]
    pub(crate) async fn register(
        &self,
        cfg: &NodeConfig,
        identity: &Identity,
        event_tx: Option<&mpsc::Sender<EngineEvent>>,
    ) -> Result<(), String> {
        let response = self
            .post_json(
                "/machine/register",
                &build_register_request(cfg, identity),
            )
            .await?;
        if let Some(error) =
            response.get("Error").and_then(|v| v.as_str())
        {
            if !error.is_empty() {
                return Err(format!(
                    "tailscale 注册被拒：{error}（auth key 是否有效/已过期）"
                ));
            }
        }
        if let Some(auth_url) =
            response.get("AuthURL").and_then(|v| v.as_str())
        {
            if !auth_url.is_empty() {
                if cfg.interactive_login {
                    // AuthURL 回报 App（UI 显示链接/打开浏览器/
                    // 复制）；日志只记等待状态不记完整链接，
                    // 链接含一次性授权凭据不进日志。
                    if let Some(tx) = event_tx {
                        let _ = tx
                            .send(EngineEvent::AuthURL(
                                auth_url.to_string(),
                            ))
                            .await;
                    }
                    eprintln!(
                        "[Orbit] tailscale 交互登录：等待用户在浏览器批准…"
                    );
                    for _ in 0..60 {
                        tokio::time::sleep(
                            std::time::Duration::from_secs(5),
                        )
                        .await;
                        let retry = self
                            .post_json(
                                "/machine/register",
                                &build_register_request(cfg, identity),
                            )
                            .await?;
                        let still_pending = retry
                            .get("AuthURL")
                            .and_then(|v| v.as_str())
                            .map(|u| !u.is_empty())
                            .unwrap_or(false);
                        if !still_pending {
                            return Ok(());
                        }
                    }
                    return Err(format!(
                        "tailscale 交互登录等待超时（5 分钟），请在节点页重新发起登录"
                    ));
                }
                return Err(format!(
                    "tailscale 需要交互登录（请开启 interactive-login 或改用 auth key）"
                ));
            }
        }
        if response
            .get("MachineAuthorized")
            .and_then(|v| v.as_bool())
            == Some(false)
        {
            return Err(
                "tailscale 节点未获授权（MachineAuthorized=false，\
                 需管理员在控制面批准设备）"
                    .into(),
            );
        }
        Ok(())
    }
}

/// map 流帧解码：u32LE 长度 + JSON。
#[derive(Default)]
pub struct MapFrameDecoder {
    buf: Vec<u8>,
}

impl MapFrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn push(
        &mut self,
        data: &[u8],
    ) -> Result<Vec<Value>, String> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 4 {
                break;
            }
            let len = u32::from_le_bytes(
                self.buf[..4].try_into().unwrap(),
            ) as usize;
            if len > MAX_MAP_FRAME_BYTES {
                return Err(format!("tailscale map 帧过大：{len}"));
            }
            if self.buf.len() < 4 + len {
                break;
            }
            let frame: Vec<u8> = self.buf.drain(..4 + len).collect();
            let value: Value = serde_json::from_slice(&frame[4..])
                .map_err(|e| {
                    format!("tailscale map 帧 JSON 无效：{e}")
                })?;
            out.push(value);
        }
        Ok(out)
    }
}

pub fn encode_map_frame(value: &Value) -> Vec<u8> {
    let body = value.to_string();
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body.as_bytes());
    out
}

// MARK: - DERP 连接

trait DerpIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl DerpIo for crate::tls_client::TlsStream {}
impl DerpIo for tokio::net::TcpStream {}

pub struct DerpSend {
    pub dst_key: [u8; 32],
    pub packet: Vec<u8>,
}

pub enum DerpEvent {
    Packet { src_key: [u8; 32], packet: Vec<u8> },
    Closed,
}

/// 连接一个 DERP 节点并完成握手，返回发送通道与事件接收端。
/// preferred=true 时发送 NotePreferred（home region）。
pub async fn connect_derp(
    node: &DerpNodeInfo,
    identity: &Identity,
    preferred: bool,
    skip_cert_verify: bool,
) -> Result<
    (mpsc::Sender<DerpSend>, mpsc::Receiver<DerpEvent>),
    String,
> {
    let port = if node.derp_port != 0 {
        node.derp_port
    } else if node.force_http {
        80
    } else {
        443
    };
    let dial_host = if !node.host_name.is_empty() {
        node.host_name.clone()
    } else if !node.ipv4.is_empty() {
        node.ipv4.clone()
    } else {
        node.ipv6.clone()
    };
    if dial_host.is_empty() {
        return Err("DERP 节点缺少 HostName/IPv4".into());
    }
    let sni = if !node.cert_name.is_empty() {
        node.cert_name
            .split(':')
            .next()
            .unwrap_or(&node.cert_name)
            .to_string()
    } else {
        dial_host.clone()
    };
    let host_header = if port == 443 || port == 80 {
        dial_host.clone()
    } else {
        format!("{dial_host}:{port}")
    };
    let request = format!(
        "GET /derp HTTP/1.1\r\nHost: {host_header}\r\n\
         Upgrade: DERP\r\nConnection: upgrade\r\n\
         User-Agent: Orbit/0.1\r\n\r\n"
    );
    let mut stream: Pin<Box<dyn DerpIo>> = if node.force_http {
        let mut tcp =
            crate::tls_client::tcp_connect(&dial_host, port).await?;
        tcp.write_all(request.as_bytes())
            .await
            .map_err(|e| format!("发送 DERP upgrade 失败：{e}"))?;
        Box::pin(tcp)
    } else {
        let mut tls = crate::tls_client::tls_connect(
            &dial_host,
            port,
            &sni,
            &TlsOptions {
                skip_cert_verify: skip_cert_verify || node.insecure_for_tests,
                alpn: vec![b"http/1.1".to_vec()],
                ..Default::default()
            },
        )
        .await?;
        tls.write_all(request.as_bytes())
            .await
            .map_err(|e| format!("发送 DERP upgrade 失败：{e}"))?;
        Box::pin(tls)
    };
    let (status, _headers, leftover) =
        crate::tls_client::read_http_head(&mut stream).await?;
    if status != 101 {
        return Err(format!("DERP upgrade 被拒（HTTP {status}）"));
    }
    // 握手：ServerKey -> ClientInfo -> ServerInfo。
    let mut decoder = DerpDecoder::new();
    let mut frames = decoder.push(&leftover)?;
    let read_frame = |frames: &mut Vec<(u8, Vec<u8>)>| {
        if frames.is_empty() {
            None
        } else {
            Some(frames.remove(0))
        }
    };
    let server_key = loop {
        if let Some((frame_type, payload)) = read_frame(&mut frames) {
            if frame_type != DERP_FRAME_SERVER_KEY
                || payload.len() != DERP_MAGIC.len() + 32
                || &payload[..DERP_MAGIC.len()] != DERP_MAGIC
            {
                return Err("DERP ServerKey 帧不符".into());
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&payload[DERP_MAGIC.len()..]);
            break key;
        }
        let mut chunk = [0u8; 8192];
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "等待 DERP ServerKey 超时".to_string())?
            .map_err(|e| format!("读取 DERP 帧失败：{e}"))?;
        if n == 0 {
            return Err("DERP 服务端在握手前关闭连接".into());
        }
        frames.extend(decoder.push(&chunk[..n])?);
    };
    let client_info =
        derp_client_info(&identity.node_private, &server_key);
    stream
        .write_all(&derp_encode_frame(
            DERP_FRAME_CLIENT_INFO,
            &client_info,
        ))
        .await
        .map_err(|e| format!("发送 DERP ClientInfo 失败：{e}"))?;
    // 等 ServerInfo（其间可能先到其它帧，暂存）。
    let mut pending_frames: Vec<(u8, Vec<u8>)> = Vec::new();
    loop {
        if let Some((frame_type, payload)) = read_frame(&mut frames) {
            if frame_type == DERP_FRAME_SERVER_INFO {
                // 解开校验服务端身份（内容为 JSON，本子集不依赖）。
                nacl_box_open(
                    &identity.node_private,
                    &server_key,
                    &payload,
                )?;
                break;
            }
            pending_frames.push((frame_type, payload));
            continue;
        }
        let mut chunk = [0u8; 8192];
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "等待 DERP ServerInfo 超时".to_string())?
            .map_err(|e| format!("读取 DERP 帧失败：{e}"))?;
        if n == 0 {
            return Err("DERP 服务端在握手前关闭连接".into());
        }
        frames.extend(decoder.push(&chunk[..n])?);
    }
    if preferred {
        stream
            .write_all(&derp_encode_frame(
                DERP_FRAME_NOTE_PREFERRED,
                &[1],
            ))
            .await
            .map_err(|e| format!("发送 DERP NotePreferred 失败：{e}"))?;
    }
    frames.splice(0..0, pending_frames);

    let (send_tx, mut send_rx) = mpsc::channel::<DerpSend>(256);
    let (event_tx, event_rx) = mpsc::channel::<DerpEvent>(256);
    tokio::spawn(async move {
        let mut decoder = decoder;
        let mut initial = frames;
        loop {
            // 先处理已缓冲帧。
            while !initial.is_empty() {
                let (frame_type, payload) = initial.remove(0);
                if !handle_derp_frame(
                    &mut stream,
                    frame_type,
                    payload,
                    &event_tx,
                )
                .await
                {
                    let _ = event_tx.send(DerpEvent::Closed).await;
                    return;
                }
            }
            let mut chunk = [0u8; 16384];
            tokio::select! {
                send = send_rx.recv() => {
                    match send {
                        Some(DerpSend { dst_key, packet }) => {
                            let mut payload = dst_key.to_vec();
                            payload.extend_from_slice(&packet);
                            if stream.write_all(&derp_encode_frame(
                                DERP_FRAME_SEND_PACKET, &payload,
                            )).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                read = stream.read(&mut chunk) => {
                    match read {
                        Ok(0) | Err(_) => break,
                        Ok(n) => match decoder.push(&chunk[..n]) {
                            Ok(new_frames) => initial = new_frames,
                            Err(_) => break,
                        },
                    }
                }
            }
        }
        let _ = event_tx.send(DerpEvent::Closed).await;
    });
    Ok((send_tx, event_rx))
}

async fn handle_derp_frame(
    stream: &mut Pin<Box<dyn DerpIo>>,
    frame_type: u8,
    payload: Vec<u8>,
    event_tx: &mpsc::Sender<DerpEvent>,
) -> bool {
    match frame_type {
        DERP_FRAME_RECV_PACKET => {
            if payload.len() < 32 {
                return true;
            }
            let mut src_key = [0u8; 32];
            src_key.copy_from_slice(&payload[..32]);
            event_tx
                .send(DerpEvent::Packet {
                    src_key,
                    packet: payload[32..].to_vec(),
                })
                .await
                .is_ok()
        }
        DERP_FRAME_PING => {
            // Ping 8B -> Pong 同 payload。
            stream
                .write_all(&derp_encode_frame(
                    DERP_FRAME_PONG,
                    &payload,
                ))
                .await
                .is_ok()
        }
        _ => true, // KeepAlive/PeerGone/Health 等忽略
    }
}

// MARK: - 引擎

pub enum TsCmd {
    ConnectTcp {
        conn_id: u64,
        target_host: String,
        target_port: u16,
        /// Ponte DEVICE: 强制 peer 选择器（每连接）。
        via_device: Option<String>,
    },
    OpenUdp {
        conn_id: u64,
        target_host: String,
        target_port: u16,
        via_device: Option<String>,
    },
    TcpData { conn_id: u64, data: Vec<u8> },
    TcpCloseWrite { conn_id: u64 },
    TcpCancel { conn_id: u64 },
    UdpData { conn_id: u64, data: Vec<u8> },
    UdpCancel { conn_id: u64 },
}

#[allow(dead_code)]
enum EngineEvent {
    MapFrame(Value),
    /// 交互登录等待授权：AuthURL 回报 App 显示。
    AuthURL(String),
    ControlError(String),
    DerpPacket {
        region: i64,
        src_key: [u8; 32],
        packet: Vec<u8>,
    },
    DerpClosed {
        region: i64,
    },
    DerpConnected {
        region: i64,
        sender: mpsc::Sender<DerpSend>,
    },
    /// 入站转发（allow-peer/exit）真实连接回读数据。
    InboundData { id: u64, data: Vec<u8> },
    InboundClosed { id: u64 },
    /// UDP 转发（exit/子网路由/allow-peer 本机交付）回复：
    /// 已合成内层 IP 包，待加密回 peer。
    UdpForwardReply { key: UdpForwardKey, packet: Vec<u8> },
    /// UDP 转发 flow 结束（idle/错误/被淘汰后任务退出）。
    UdpForwardClosed { key: UdpForwardKey, flow_id: u64 },
}

struct PeerState {
    node: PeerNode,
    crypto: PeerCrypto,
    direct_endpoint: Option<SocketAddr>,
    candidate_endpoints: Vec<SocketAddr>,
    last_handshake_sent: Option<Instant>,
    queued: VecDeque<Vec<u8>>,
    want_session: bool,
}

struct PendingDns {
    conn_id: u64,
    target_port: u16,
    is_tcp: bool,
    deadline: Instant,
    query_id: u16,
    via_peer: Option<[u8; 32]>,
}

const DNS_ID_BASE: u64 = u64::MAX - 4096;
const MAX_DERP_REGIONS: usize = 4;
/// netmap 规模封顶（隧道峰值 ≤50MB）：控制面帧
/// 上限 8MiB、peers 1024、单 peer 字段条数封顶，
/// 防异常/超大 tailnet 把扩展内存打爆。个人
/// tailnet 远低于此；超限截断并保留先到 peers。
const MAX_MAP_FRAME_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONTROL_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_NETMAP_PEERS: usize = 1024;
const MAX_PEER_FIELD_ITEMS: usize = 64;
const MAX_DERP_MAP_REGIONS: usize = 128;
const MAX_DERP_NODES_PER_REGION: usize = 64;
const MAX_CANDIDATE_ENDPOINTS: usize = 32;

pub struct TsEngine {
    cfg: NodeConfig,
    sink: EventSink,
    identity: Identity,
    netmap: Netmap,
    peers: HashMap<[u8; 32], PeerState>,
    stack: Option<WgStack>,
    udp_socket: Option<Arc<tokio::net::UdpSocket>>,
    derp_senders: HashMap<i64, mpsc::Sender<DerpSend>>,
    derp_connecting: std::collections::HashSet<i64>,
    home_derp: i64,
    tcp_connected: HashMap<u64, bool>,
    dns_pending: HashMap<u64, PendingDns>,
    next_dns: u64,
    pending_cmds: VecDeque<(Instant, TsCmd)>,
    control_error: Option<String>,
    /// 上次已上报的状态摘要 JSON（变化才发 Notice，
    /// netmap 高频增量不刷屏）。
    last_status_notice: String,
    stun_txid: Option<[u8; 12]>,
    learned_endpoint: Option<SocketAddr>,
    last_stun: Option<Instant>,
    endpoint_update_tx: Option<mpsc::Sender<(Vec<String>, i64)>>,
    /// 入站转发连接的写通道（stack 数据 -> 真实连接）。
    inbound_writers: HashMap<u64, mpsc::Sender<Vec<u8>>>,
    inbound_tx: Option<mpsc::Sender<EngineEvent>>,
    /// 路由表缓存：netmap 变化时重建。此前每包/poll 都
    /// build_routes（Vec 分配 + 出口选择器字符串处理）。
    routes_cache: Vec<(IpNet, [u8; 32])>,
    /// Ponte 每连接强制路由：目的 IP -> (conn_id, peer,
    /// 最近发包时刻)。出站包优先于 routes_cache 发往
    /// 指定 peer（DEVICE: 语义）；同目的 IP 多设备并发
    /// 时最近连接胜出（内层包无 conn 标识的固有限制），
    /// 10 分钟无包过期清理，容量封顶防无界增长。
    forced_dst: HashMap<IpAddr, (u64, [u8; 32], Instant)>,
    /// advertise-routes 预解析网段（配置静态，构造时解析）。
    advertise_route_nets: Vec<IpNet>,
    /// UDP 转发 flow 表（exit 与 allow-peer 本机交付共用，
    /// 上限见 MAX_UDP_FORWARD_FLOWS）。
    udp_forward_flows: HashMap<UdpForwardKey, UdpForwardFlow>,
    next_udp_forward_id: u64,
    /// poll_into 复用缓冲（容量跨轮保留）。
    poll_packets: Vec<Vec<u8>>,
    poll_events: Vec<StackEvent>,
    /// 最近活动时刻（命令/入站包/转发流量）：空闲超时
    /// idle-timeout 判定用，控制面心跳不算活动。
    last_activity: Instant,
}

/// 空闲超时纯判定（单测覆盖）：timeout=0 不回收；
/// 有在途工作不回收；空闲时长达到 timeout 回收。
fn idle_timed_out(timeout_secs: u64, idle: Duration, busy: bool) -> bool {
    timeout_secs > 0
        && !busy
        && idle >= Duration::from_secs(timeout_secs)
}

/// 栈 poll tick 间隔下限（有活动时与原固定 50ms 一致）
/// 与上限（空闲退避，与 1 秒 maintenance 同频，
/// 唤醒次数降为原来的 1/20）。
const TS_TICK_MIN: Duration = Duration::from_millis(50);
const TS_TICK_MAX: Duration = Duration::from_secs(1);

/// 下一次栈 poll 的等待时长：本轮有包/事件产出则
/// 保持 50ms 高频；否则按栈内下一定时器（重传/
/// 延迟 ACK 等 smoltcp poll_delay）等待，钳制在
/// [50ms, 1s]，无定时器（栈空/全空闲）退避到 1s。
/// 入站包/命令/事件到达时各 handler 已即时 poll，
/// 且主循环把 tick 拉回 50ms，故退避不延迟新流量；
/// DERP 保活/握手重试/打洞由 1 秒 maintenance 与
/// 事件驱动，不受 tick 退避影响。
fn next_ts_tick_delay(
    had_activity: bool,
    stack_poll_delay: Option<Duration>,
) -> Duration {
    if had_activity {
        return TS_TICK_MIN;
    }
    stack_poll_delay
        .unwrap_or(TS_TICK_MAX)
        .clamp(TS_TICK_MIN, TS_TICK_MAX)
}

impl TsEngine {
    pub fn new(cfg: NodeConfig, sink: EventSink) -> Result<Self, String> {
        validate_config(&cfg)?;
        let identity = Identity::from_config(&cfg);
        let advertise_route_nets = cfg
            .advertise_routes
            .iter()
            .filter_map(|route| IpNet::parse(route))
            .collect();
        Ok(Self {
            cfg,
            sink,
            identity,
            netmap: Netmap::default(),
            peers: HashMap::new(),
            stack: None,
            udp_socket: None,
            derp_senders: HashMap::new(),
            derp_connecting: std::collections::HashSet::new(),
            home_derp: 0,
            tcp_connected: HashMap::new(),
            dns_pending: HashMap::new(),
            next_dns: 0,
            pending_cmds: VecDeque::new(),
            control_error: None,
            last_status_notice: String::new(),
            stun_txid: None,
            learned_endpoint: None,
            last_stun: None,
            endpoint_update_tx: None,
            inbound_writers: HashMap::new(),
            inbound_tx: None,
            routes_cache: Vec::new(),
            forced_dst: HashMap::new(),
            advertise_route_nets,
            udp_forward_flows: HashMap::new(),
            next_udp_forward_id: 1,
            poll_packets: Vec::new(),
            poll_events: Vec::new(),
            last_activity: Instant::now(),
        })
    }

    fn ready(&self) -> bool {
        self.stack.is_some()
    }

    pub async fn run(mut self, mut cmd_rx: mpsc::Receiver<TsCmd>) {
        let (event_tx, mut event_rx) =
            mpsc::channel::<EngineEvent>(512);
        let (update_tx, update_rx) =
            mpsc::channel::<(Vec<String>, i64)>(16);
        self.endpoint_update_tx = Some(update_tx);
        self.inbound_tx = Some(event_tx.clone());
        let control_handle = tokio::spawn(control_task(
            self.cfg.clone(),
            self.identity.clone(),
            event_tx.clone(),
            update_rx,
        ));
        if !self.cfg.derp_only {
            // listen-port 指定时绑该端口（v6 失败回退
            // v4 同端口，绝不静默换随机端口）；bind_ip
            // 为出口接口绑定（CELLULAR 上一跳），必需
            // 语义失败上报且不直连，偏好语义回退默认。
            let bind_ip: Option<IpAddr> =
                self.cfg.bind_ip.parse().ok();
            if self.cfg.bind_required && bind_ip.is_none() {
                (self.sink)(0, Event::Error(
                    "tailscale 必需出口接口不可用（无蜂窝接口地址），直连 socket 未建立"
                        .into()));
            } else {
                let port = self.cfg.listen_port;
                let primary: SocketAddr = match bind_ip {
                    Some(ip) => SocketAddr::new(ip, port),
                    None => format!("[::]:{port}")
                        .parse().unwrap(),
                };
                match tokio::net::UdpSocket::bind(primary).await {
                    Ok(socket) => {
                        self.udp_socket = Some(Arc::new(socket))
                    }
                    Err(e) => {
                        let fallback: SocketAddr =
                            format!("0.0.0.0:{port}")
                                .parse().unwrap();
                        let can_fallback = bind_ip.is_none()
                            || self.cfg.bind_fallback;
                        if can_fallback {
                            match tokio::net::UdpSocket::bind(
                                fallback,
                            ).await {
                                Ok(socket) => {
                                    self.udp_socket =
                                        Some(Arc::new(socket));
                                }
                                Err(e2) => {
                                    (self.sink)(0,
                                        Event::Error(format!(
                                        "tailscale listen-port {port} 绑定失败：{e2}（直连不可用，DERP 仍可用）")));
                                }
                            }
                        } else {
                            (self.sink)(0, Event::Error(
                                format!(
                                "tailscale 出口接口绑定失败：{e}（必需语义，不回退直连）")));
                        }
                    }
                }
            }
        }

        // 栈 poll tick 自适应：有活动 50ms，空闲按栈内
        // 定时器退避至最长 1s（见 next_ts_tick_delay）；
        // 命令/事件/入站包到达即拉回 50ms。此前固定
        // 50ms interval，引擎常驻时每秒唤醒 20 次空转。
        let tick_sleep = tokio::time::sleep(TS_TICK_MIN);
        tokio::pin!(tick_sleep);
        let mut maintenance =
            tokio::time::interval(Duration::from_secs(1));
        let mut udp_buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(cmd) => {
                            self.last_activity = Instant::now();
                            if self.ready() {
                                self.handle_cmd(cmd).await;
                            } else if self.pending_cmds.len() < 512 {
                                self.pending_cmds.push_back((Instant::now(), cmd));
                            } else {
                                // 未就绪排队上限：超限明确报错，
                                // 不无界囤积命令（含 TcpData 字节）。
                                match cmd {
                                    TsCmd::ConnectTcp {
                                        conn_id, ..
                                    }
                                    | TsCmd::OpenUdp {
                                        conn_id, ..
                                    } => {
                                        (self.sink)(
                                            conn_id,
                                            Event::Error(
                                                "tailscale 未就绪排队已满"
                                                    .into(),
                                            ),
                                        );
                                    }
                                    _ => {}
                                }
                            }
                            tick_sleep.as_mut().reset(
                                tokio::time::Instant::now()
                                    + TS_TICK_MIN);
                        }
                        None => break,
                    }
                }
                event = event_rx.recv() => {
                    match event {
                        Some(event) => {
                            // 入站数据/转发回复算活动；控制面
                            // MapFrame/心跳不算，否则空闲超时
                            // 永不触发。
                            if matches!(
                                event,
                                EngineEvent::DerpPacket { .. }
                                    | EngineEvent::InboundData { .. }
                                    | EngineEvent::UdpForwardReply { .. }
                            ) {
                                self.last_activity = Instant::now();
                            }
                            self.handle_event(event, &event_tx).await;
                            tick_sleep.as_mut().reset(
                                tokio::time::Instant::now()
                                    + TS_TICK_MIN);
                        }
                        None => break,
                    }
                }
                recv = async {
                    match &self.udp_socket {
                        Some(socket) => socket.recv_from(&mut udp_buf).await
                            .map(|(n, addr)| (n, addr)),
                        None => std::future::pending().await,
                    }
                } => {
                    if let Ok((n, addr)) = recv {
                        self.last_activity = Instant::now();
                        let packet = udp_buf[..n].to_vec();
                        self.handle_udp_packet(packet, addr).await;
                        tick_sleep.as_mut().reset(
                            tokio::time::Instant::now()
                                + TS_TICK_MIN);
                    }
                }
                _ = &mut tick_sleep => {
                    let had_activity = self.poll_stack().await;
                    let delay = next_ts_tick_delay(
                        had_activity,
                        self.stack
                            .as_mut()
                            .and_then(|s| s.poll_delay()));
                    tick_sleep.as_mut().reset(
                        tokio::time::Instant::now() + delay);
                }
                _ = maintenance.tick() => {
                    if self.idle_timed_out() {
                        eprintln!(
                            "[Orbit] tailscale 引擎空闲超过 {}s，停机回收（下次连接重建）",
                            self.cfg.ts_idle_timeout
                        );
                        break;
                    }
                    self.maintenance(&event_tx).await;
                }
            }
        }
        control_handle.abort();
    }

    /// 空闲超时判定：idle-timeout>0、无在途命令/连接/
    /// 转发 flow 且距最近活动超过超时。引擎停机后命令
    /// 通道关闭，Manager 下次取引擎时重建。
    fn idle_timed_out(&self) -> bool {
        idle_timed_out(
            self.cfg.ts_idle_timeout,
            self.last_activity.elapsed(),
            !self.pending_cmds.is_empty()
                || !self.tcp_connected.is_empty()
                || !self.dns_pending.is_empty()
                || !self.udp_forward_flows.is_empty()
                || !self.inbound_writers.is_empty(),
        )
    }

    async fn handle_event(
        &mut self,
        event: EngineEvent,
        event_tx: &mpsc::Sender<EngineEvent>,
    ) {
        match event {
            EngineEvent::MapFrame(frame) => {
                self.netmap.apply_map_response(&frame);
                self.control_error = None;
                self.rebuild_peers();
                self.routes_cache =
                    build_routes(&self.netmap, &self.cfg);
                self.ensure_stack().await;
                self.emit_joined_notice();
                self.ensure_derp(event_tx);
                self.maybe_stun().await;
                if self.ready() {
                    let pending: Vec<TsCmd> = self
                        .pending_cmds
                        .drain(..)
                        .map(|(_, cmd)| cmd)
                        .collect();
                    for cmd in pending {
                        self.handle_cmd(cmd).await;
                    }
                }
            }
            EngineEvent::AuthURL(url) => {
                self.emit_status_notice(json!({
                    "kind": "tailscale-status",
                    "scope": self.cfg.status_scope,
                    "state": "waiting-auth",
                    "auth_url": url,
                    "control_url": self.cfg.control_url,
                    "hostname": self.cfg.hostname,
                }));
            }
            EngineEvent::ControlError(error) => {
                self.control_error = Some(error.clone());
                self.emit_status_notice(json!({
                    "kind": "tailscale-status",
                    "scope": self.cfg.status_scope,
                    "state": "error",
                    "message": error,
                    "control_url": self.cfg.control_url,
                    "hostname": self.cfg.hostname,
                }));
            }
            EngineEvent::DerpPacket {
                region: _,
                src_key,
                packet,
            } => {
                self.handle_peer_packet(packet, Some(src_key), None)
                    .await;
            }
            EngineEvent::DerpClosed { region } => {
                self.derp_senders.remove(&region);
                self.derp_connecting.remove(&region);
            }
            EngineEvent::InboundData { id, data } => {
                if let Some(stack) = &mut self.stack {
                    stack.send_tcp(id, &data);
                }
                self.poll_stack().await;
            }
            EngineEvent::InboundClosed { id } => {
                self.inbound_writers.remove(&id);
                if let Some(stack) = &mut self.stack {
                    stack.close_write_tcp(id);
                }
                self.poll_stack().await;
            }
            EngineEvent::UdpForwardReply { key, packet } => {
                if let Some(flow) = self.udp_forward_flows.get_mut(&key)
                {
                    flow.last_seen = Instant::now();
                }
                // 回复合成包加密回原 peer（直连优先、DERP 回退，
                // 与栈出站包同一路径）。
                self.send_inner_to_peer(key.peer_key, packet).await;
            }
            EngineEvent::UdpForwardClosed { key, flow_id } => {
                // 只清同一代 flow，避免误删已重建的同键 flow。
                if self
                    .udp_forward_flows
                    .get(&key)
                    .map(|flow| flow.id == flow_id)
                    .unwrap_or(false)
                {
                    self.udp_forward_flows.remove(&key);
                }
            }
            EngineEvent::DerpConnected { region, sender } => {
                self.derp_senders.insert(region, sender);
                self.derp_connecting.remove(&region);
                // DERP 就绪后补发排队握手。
                let keys: Vec<[u8; 32]> = self
                    .peers
                    .iter()
                    .filter(|(_, p)| {
                        p.want_session && !p.crypto.has_session()
                    })
                    .map(|(k, _)| *k)
                    .collect();
                for key in keys {
                    self.initiate_handshake(key, true).await;
                }
            }
        }
    }

    /// 状态摘要上报 App（Event::Notice，conn_id=0）：
    /// 同内容不重复发。摘要不含密钥/auth key。
    fn emit_status_notice(&mut self, value: Value) {
        let text = value.to_string();
        if text == self.last_status_notice {
            return;
        }
        self.last_status_notice = text.clone();
        (self.sink)(0, Event::Notice(text));
    }

    /// netmap 到达后上报已加入摘要：tailnet 域名、
    /// 本机 tailnet IP、在线对端数。
    fn emit_joined_notice(&mut self) {
        let Some(self_node) = &self.netmap.self_node else {
            return;
        };
        let addresses: Vec<String> = self_node
            .addresses
            .iter()
            .map(|net| net.addr.to_string())
            .collect();
        let online = self
            .netmap
            .peers
            .iter()
            .filter(|peer| peer.online == Some(true))
            .count();
        self.emit_status_notice(json!({
            "kind": "tailscale-status",
            "scope": self.cfg.status_scope,
            "state": "joined",
            "tailnet": self.netmap.domain,
            "self_name": self_node.name,
            "addresses": addresses,
            "peer_count": self.netmap.peers.len(),
            "online_peer_count": online,
            "control_url": self.cfg.control_url,
            "hostname": self.cfg.hostname,
        }));
    }

    fn rebuild_peers(&mut self) {
        let mut next: HashMap<[u8; 32], PeerState> = HashMap::new();
        for node in self.netmap.peers.clone() {
            let candidates: Vec<SocketAddr> = node
                .endpoints
                .iter()
                .filter_map(|e| e.parse::<SocketAddr>().ok())
                .collect();
            if let Some(mut existing) =
                self.peers.remove(&node.node_key)
            {
                existing.node = node;
                if !candidates.is_empty() {
                    existing.candidate_endpoints = candidates;
                }
                next.insert(existing.node.node_key, existing);
            } else {
                let crypto = PeerCrypto::new(
                    self.identity.node_private,
                    node.node_key,
                    [0u8; 32],
                    None,
                );
                next.insert(
                    node.node_key,
                    PeerState {
                        node,
                        crypto,
                        direct_endpoint: None,
                        candidate_endpoints: candidates,
                        last_handshake_sent: None,
                        queued: VecDeque::new(),
                        want_session: false,
                    },
                );
            }
        }
        self.peers = next;
        if let Some(self_node) = &self.netmap.self_node {
            if self_node.home_derp != 0 {
                self.home_derp = self_node.home_derp;
            }
        }
        if self.home_derp == 0 {
            if let Some(region) =
                self.netmap.derp_regions.keys().min().copied()
            {
                self.home_derp = region;
            }
        }
        // peer 已从 netmap 移除：其 UDP 转发 flow 一并回收
        // （drop 发送端，flow 任务随即退出）。
        let peers = &self.peers;
        self.udp_forward_flows
            .retain(|key, _| peers.contains_key(&key.peer_key));
    }

    /// allow-peer-access 直通端口：配置
    /// peer-passthrough-ports 非空时以其为准，否则
    /// 默认常用服务端口集。
    fn peer_ports(&self) -> Vec<u16> {
        if self.cfg.peer_ports.is_empty() {
            vec![22, 80, 443, 8080, 8443, 3389, 5900]
        } else {
            self.cfg.peer_ports.clone()
        }
    }

    async fn ensure_stack(&mut self) {
        if self.stack.is_some() {
            return;
        }
        let (v4, v6) = self.netmap.self_addresses();
        if v4.is_none() && v6.is_none() {
            return;
        }
        let mtu = if self.cfg.mtu != 0 {
            self.cfg.mtu as usize
        } else {
            1280
        };
        let mut stack = WgStack::new(v4, v6, mtu);
        if self.cfg.allow_peer_access {
            for port in self.peer_ports() {
                let _ = stack.listen_tcp(port);
            }
        }
        if self.cfg.accept_incoming
            || self.cfg.advertise_exit_node
            || !self.cfg.advertise_routes.is_empty()
        {
            // exit-node/advertise-routes：any_ip 终结任意
            // 目的 SYN，TcpAccepted 携带目的供转发。
            stack.set_any_ip(true);
        }
        self.stack = Some(stack);
        // 上报 home DERP 偏好（非流式 map 更新）。
        self.send_endpoint_update();
    }

    fn send_endpoint_update(&self) {
        if let Some(tx) = &self.endpoint_update_tx {
            let endpoints = self
                .learned_endpoint
                .map(|addr| vec![addr.to_string()])
                .unwrap_or_default();
            let _ = tx.try_send((endpoints, self.home_derp));
        }
    }

    fn ensure_derp(&mut self, event_tx: &mpsc::Sender<EngineEvent>) {
        let mut regions: Vec<i64> = Vec::new();
        if self.home_derp != 0 {
            regions.push(self.home_derp);
        }
        for peer in self.peers.values() {
            if peer.node.home_derp != 0
                && !regions.contains(&peer.node.home_derp)
            {
                regions.push(peer.node.home_derp);
            }
        }
        regions.truncate(MAX_DERP_REGIONS);
        for region_id in regions {
            if self.derp_senders.contains_key(&region_id)
                || self.derp_connecting.contains(&region_id)
            {
                continue;
            }
            let Some(region) =
                self.netmap.derp_regions.get(&region_id).cloned()
            else {
                continue;
            };
            self.derp_connecting.insert(region_id);
            let identity = self.identity.clone();
            let skip_cert_verify = self.cfg.skip_cert_verify;
            let event_tx = event_tx.clone();
            let preferred = region_id == self.home_derp;
            tokio::spawn(async move {
                let mut last_err = String::new();
                for node in region
                    .nodes
                    .iter()
                    .filter(|n| !n.stun_only)
                {
                    match connect_derp(node, &identity, preferred, skip_cert_verify).await
                    {
                        Ok((send_tx, mut event_rx)) => {
                            let _ = event_tx
                                .send(EngineEvent::DerpConnected {
                                    region: region_id,
                                    sender: send_tx,
                                })
                                .await;
                            while let Some(event) = event_rx.recv().await
                            {
                                match event {
                                    DerpEvent::Packet {
                                        src_key,
                                        packet,
                                    } => {
                                        let _ = event_tx
                                            .send(EngineEvent::DerpPacket {
                                                region: region_id,
                                                src_key,
                                                packet,
                                            })
                                            .await;
                                    }
                                    DerpEvent::Closed => break,
                                }
                            }
                            break;
                        }
                        Err(e) => last_err = e,
                    }
                }
                if !last_err.is_empty() {
                    eprintln!(
                        "[Orbit] tailscale DERP region {region_id} 连接失败：{last_err}"
                    );
                }
                let _ = event_tx
                    .send(EngineEvent::DerpClosed { region: region_id })
                    .await;
            });
        }
    }
}

impl TsEngine {
    async fn handle_cmd(&mut self, cmd: TsCmd) {
        match cmd {
            TsCmd::ConnectTcp {
                conn_id,
                target_host,
                target_port,
                via_device,
            } => {
                self.start_connect(
                    conn_id,
                    target_host,
                    target_port,
                    true,
                    via_device,
                )
                .await
            }
            TsCmd::OpenUdp {
                conn_id,
                target_host,
                target_port,
                via_device,
            } => {
                self.start_connect(
                    conn_id,
                    target_host,
                    target_port,
                    false,
                    via_device,
                )
                .await
            }
            TsCmd::TcpData { conn_id, data } => {
                if let Some(stack) = &mut self.stack {
                    stack.send_tcp(conn_id, &data);
                }
            }
            TsCmd::TcpCloseWrite { conn_id } => {
                if let Some(stack) = &mut self.stack {
                    stack.close_write_tcp(conn_id);
                }
            }
            TsCmd::TcpCancel { conn_id } => {
                if let Some(stack) = &mut self.stack {
                    stack.cancel(conn_id);
                }
                self.tcp_connected.remove(&conn_id);
                self.forced_dst.retain(|_, (id, _, _)| *id != conn_id);
            }
            TsCmd::UdpData { conn_id, data } => {
                if let Some(stack) = &mut self.stack {
                    // 失败已在栈层计数；会话不存在时上报
                    // 让上层清理，缓冲满丢包不终止会话。
                    if let Err(e) = stack.send_udp(conn_id, &data) {
                        if e.contains("不存在") {
                            (self.sink)(conn_id, Event::Error(e));
                        }
                    }
                }
                self.poll_stack().await;
            }
            TsCmd::UdpCancel { conn_id } => {
                if let Some(stack) = &mut self.stack {
                    stack.cancel(conn_id);
                }
                self.forced_dst.retain(|_, (id, _, _)| *id != conn_id);
            }
        }
    }

    async fn start_connect(
        &mut self,
        conn_id: u64,
        target_host: String,
        target_port: u16,
        is_tcp: bool,
        via_device: Option<String>,
    ) {
        // Ponte DEVICE: 先把选择器解析成 peer，找不到/
        // 歧义明确报错，不回退普通选路冒充经设备转发。
        let via_peer = match &via_device {
            None => None,
            Some(selector) => match find_ponte_peer(
                &self.netmap,
                selector,
            ) {
                Some(key) => Some(key),
                None => {
                    (self.sink)(
                        conn_id,
                        Event::Error(format!(
                            "Ponte 设备 {selector} 不在 tailnet 内或名称歧义（对端需加入同一 tailnet 并通告子网路由/exit node）"
                        )),
                    );
                    return;
                }
            },
        };
        // 1) IP 字面量；2) MagicDNS；3) 隧道内 DNS；4) 本地解析。
        if let Ok(ip) = target_host.parse::<IpAddr>() {
            if !ip_version_allows(ip, &self.cfg.ip_version) {
                (self.sink)(
                    conn_id,
                    Event::Error(format!(
                        "tailscale 目标 {ip} 与 ip-version={} 不符",
                        self.cfg.ip_version
                    )),
                );
                return;
            }
            self.connect_to_ip(conn_id, ip, target_port, is_tcp, via_peer)
                .await;
            return;
        }
        // accept-dns=false（官方语义）：不用 MagicDNS
        // 与控制面 resolver，仅显式 dns-server 生效。
        if self.cfg.accept_dns {
            if let Some(ip) = self.netmap.resolve_magic_filtered(
                &target_host, self.cfg.prefer_ipv6,
                &self.cfg.ip_version,
            ) {
                self.connect_to_ip(
                    conn_id, ip, target_port, is_tcp, via_peer,
                )
                .await;
                return;
            }
        }
        if self.cfg.accept_dns
            && self.netmap.is_magic_name(&target_host) {
            (self.sink)(
                conn_id,
                Event::Error(format!(
                    "tailscale MagicDNS 无此节点：{target_host}（peer 是否在线/已共享）"
                )),
            );
            return;
        }
        let resolver = self
            .cfg
            .dns_servers
            .first()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .or_else(|| {
                if self.cfg.accept_dns {
                    self.netmap.resolvers.first().copied()
                } else {
                    None
                }
            });
        if let Some(resolver) = resolver {
            if route_to_peer(&self.routes_cache, resolver).is_some() {
                self.start_tunnel_dns(
                    conn_id,
                    &target_host,
                    target_port,
                    is_tcp,
                    resolver,
                    via_peer,
                )
                .await;
                return;
            }
        }
        // 本地解析回退（域名泄漏到本地 DNS，README 注明）：
        // 与 TCP 拨号共用 filter_sort 按 ip-version 过滤/
        // 排序，此前直接取解析器首个结果、完全忽略
        // ip-version 与 prefer_ipv6。
        match tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((target_host.as_str(), target_port)),
        )
        .await
        {
            Ok(Ok(addrs)) => {
                let addrs =
                    crate::tls_client::filter_sort_socket_addrs(
                        addrs.collect(),
                        &self.cfg.ip_version,
                        Some(self.cfg.prefer_ipv6),
                    );
                match addrs.first() {
                    Some(addr) => {
                        self.connect_to_ip(
                            conn_id,
                            addr.ip(),
                            target_port,
                            is_tcp,
                            via_peer,
                        )
                        .await
                    }
                    None => (self.sink)(
                        conn_id,
                        Event::Error(format!(
                            "解析 {target_host} 无符合 ip-version={} 的地址",
                            self.cfg.ip_version
                        )),
                    ),
                }
            }
            _ => (self.sink)(
                conn_id,
                Event::Error(format!("解析 {target_host} 失败")),
            ),
        }
    }

    async fn start_tunnel_dns(
        &mut self,
        conn_id: u64,
        target_host: &str,
        target_port: u16,
        is_tcp: bool,
        resolver: IpAddr,
        via_peer: Option<[u8; 32]>,
    ) {
        let (self_v4, self_v6) = self.netmap.self_addresses();
        let qtype = dns_qtype_for(
            &self.cfg.ip_version,
            self.cfg.prefer_ipv6,
            self_v4.is_some(),
            self_v6.is_some(),
        );
        let query_id = (crate::random_u32() & 0xFFFF) as u16;
        let dns_conn = DNS_ID_BASE + self.next_dns;
        self.next_dns += 1;
        let query =
            crate::wireguard::build_dns_query(query_id, target_host, qtype);
        let Some(stack) = &mut self.stack else {
            (self.sink)(
                conn_id,
                Event::Error("tailscale 尚未就绪".into()),
            );
            return;
        };
        if stack.open_udp(dns_conn, resolver, 53).is_err()
            || stack.send_udp(dns_conn, &query).is_err()
        {
            (self.sink)(
                conn_id,
                Event::Error("tailscale 隧道内 DNS 发起失败".into()),
            );
            return;
        }
        self.dns_pending.insert(
            dns_conn,
            PendingDns {
                conn_id,
                target_port,
                is_tcp,
                deadline: Instant::now() + Duration::from_secs(8),
                query_id,
                via_peer,
            },
        );
        self.poll_stack().await;
    }

    async fn connect_to_ip(
        &mut self,
        conn_id: u64,
        ip: IpAddr,
        port: u16,
        is_tcp: bool,
        via_peer: Option<[u8; 32]>,
    ) {
        let (self_v4, self_v6) = self.netmap.self_addresses();
        if Some(ip) == self_v4.map(IpAddr::V4)
            || Some(ip) == self_v6.map(IpAddr::V6)
        {
            (self.sink)(
                conn_id,
                Event::Error(
                    "tailscale 连接本节点自身地址未实现（本地交付不支持）"
                        .into(),
                ),
            );
            return;
        }
        // Ponte 强制 peer 优先于路由表（DEVICE: 语义：
        // 目的无论局域网子网还是互联网都经该设备，
        // 前提是对端通告了相应子网/exit 路由，控制面
        // AllowedIPs 决定对端是否接受转发）。
        let peer_key = match via_peer {
            Some(key) => key,
            None => match route_to_peer(&self.routes_cache, ip) {
                Some(key) => key,
                None => {
                    (self.sink)(
                        conn_id,
                        Event::Error(format!(
                            "tailscale 无到 {ip} 的路由（子网路由需 accept-routes=true，\
                             默认路由需配置 exit-node，peer 地址需在 netmap 内）"
                        )),
                    );
                    return;
                }
            },
        };
        if via_peer.is_some() {
            if self.forced_dst.len() >= 1024 {
                let cutoff = Instant::now()
                    - Duration::from_secs(600);
                self.forced_dst
                    .retain(|_, (_, _, at)| *at > cutoff);
            }
            self.forced_dst
                .insert(ip, (conn_id, peer_key, Instant::now()));
        }
        if let Some(peer) = self.peers.get_mut(&peer_key) {
            peer.want_session = true;
        }
        let Some(stack) = &mut self.stack else {
            (self.sink)(
                conn_id,
                Event::Error("tailscale 尚未就绪".into()),
            );
            return;
        };
        let result = if is_tcp {
            self.tcp_connected.insert(conn_id, false);
            stack.connect_tcp(conn_id, ip, port)
        } else {
            stack.open_udp(conn_id, ip, port)
        };
        match result {
            Ok(()) => {
                if !is_tcp {
                    (self.sink)(conn_id, Event::Connected);
                }
                self.poll_stack().await;
                self.ensure_peer_session(peer_key).await;
            }
            Err(e) => {
                self.tcp_connected.remove(&conn_id);
                (self.sink)(conn_id, Event::Error(e));
            }
        }
    }

    async fn ensure_peer_session(&mut self, peer_key: [u8; 32]) {
        let needs = self
            .peers
            .get(&peer_key)
            .map(|p| !p.crypto.has_session())
            .unwrap_or(false);
        if needs {
            self.initiate_handshake(peer_key, false).await;
        }
    }

    /// 发起 WG 握手：直连候选 endpoint + DERP 双发
    /// （magicsock 子集），并 disco ping 探直连路径。
    async fn initiate_handshake(
        &mut self,
        peer_key: [u8; 32],
        force: bool,
    ) {
        let (initiation, candidates, disco_key, home_derp) = {
            let Some(peer) = self.peers.get_mut(&peer_key) else {
                return;
            };
            if !force {
                if let Some(sent) = peer.last_handshake_sent {
                    if sent.elapsed() < Duration::from_secs(5) {
                        return;
                    }
                }
            }
            peer.last_handshake_sent = Some(Instant::now());
            (
                peer.crypto.create_initiation(),
                rank_candidates(
                    &peer.candidate_endpoints,
                    peer.direct_endpoint,
                    None,
                ),
                peer.node.disco_key,
                peer.node.home_derp,
            )
        };
        if !self.cfg.derp_only {
            if let Some(socket) = &self.udp_socket {
                for addr in candidates.iter().take(4) {
                    let _ = socket.send_to(&initiation, addr).await;
                }
                // disco ping 探路。
                if let Some(disco_key) = disco_key {
                    let mut txid = [0u8; 12];
                    txid.copy_from_slice(&crate::random_bytes(12));
                    let ping = disco_encode(
                        &self.identity.disco_private,
                        &disco_key,
                        &DiscoMessage::Ping {
                            txid,
                            node_key: self.identity.node_public(),
                        },
                    );
                    for addr in candidates.iter().take(4) {
                        let _ = socket.send_to(&ping, addr).await;
                    }
                    self.send_via_derp(peer_key, home_derp, ping).await;
                }
            }
        }
        self.send_via_derp(peer_key, home_derp, initiation).await;
    }

    async fn send_via_derp(
        &self,
        peer_key: [u8; 32],
        peer_home_derp: i64,
        packet: Vec<u8>,
    ) {
        // 优先 peer 所在 region，其次 home region。try_send
        // 失败时从错误里取回 packet 再试下一 region，
        // 不再每包 clone 一份。
        let mut packet = packet;
        for region in [peer_home_derp, self.home_derp] {
            if region == 0 {
                continue;
            }
            if let Some(sender) = self.derp_senders.get(&region) {
                match sender.try_send(DerpSend {
                    dst_key: peer_key,
                    packet,
                }) {
                    Ok(()) => return,
                    Err(mpsc::error::TrySendError::Full(send)) => {
                        packet = send.packet;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return;
                    }
                }
            }
        }
    }

    /// 发送 WG 包到 peer：直连确认后走直连，否则 DERP，
    /// 无 DERP 时试候选 endpoint。
    async fn send_to_peer(
        &mut self,
        peer_key: [u8; 32],
        packet: Vec<u8>,
    ) {
        // 只需首个候选 endpoint（Copy），不再整表 clone。
        let (direct, candidate, home_derp) =
            match self.peers.get(&peer_key) {
                Some(peer) => (
                    peer.direct_endpoint,
                    peer.candidate_endpoints.first().copied(),
                    peer.node.home_derp,
                ),
                None => return,
            };
        if !self.cfg.derp_only {
            if let (Some(socket), Some(addr)) =
                (&self.udp_socket, direct)
            {
                if socket.send_to(&packet, addr).await.is_ok() {
                    return;
                }
            }
        }
        let derp_available = [home_derp, self.home_derp]
            .iter()
            .any(|r| *r != 0 && self.derp_senders.contains_key(r));
        if derp_available {
            self.send_via_derp(peer_key, home_derp, packet).await;
            return;
        }
        if !self.cfg.derp_only {
            if let (Some(socket), Some(addr)) =
                (&self.udp_socket, candidate)
            {
                let _ = socket.send_to(&packet, addr).await;
            }
        }
    }

    /// 入站 TCP 接受：allow-peer-access 转本机同端口；
    /// exit-node/advertise-routes 转真实目的；其余关闭。
    fn handle_inbound_accept(&mut self, id: u64, port: u16, dst: IpAddr) {
        let (self_v4, self_v6) = self.netmap.self_addresses();
        let is_self = self_v4.map(IpAddr::V4) == Some(dst)
            || self_v6.map(IpAddr::V6) == Some(dst);
        if !is_self && self.cfg.accept_incoming {
            // accept-incoming：非本机目的交 Swift 按
            // [Rule] 决策，不直连绕过规则。
            self.tcp_connected.insert(id, true);
            (self.sink)(id, Event::Inbound {
                dst: dst.to_string(),
                port,
            });
            return;
        }
        let target: Option<SocketAddr> = if is_self {
            if self.cfg.allow_peer_access
                && self.peer_ports().contains(&port)
            {
                let local: IpAddr = if dst.is_ipv6() {
                    "::1".parse().unwrap()
                } else {
                    "127.0.0.1".parse().unwrap()
                };
                Some(SocketAddr::new(local, port))
            } else {
                None
            }
        } else if self.cfg.advertise_exit_node
            || self
                .advertise_route_nets
                .iter()
                .any(|net| net.contains(dst))
        {
            Some(SocketAddr::new(dst, port))
        } else {
            None
        };
        let Some(target) = target else {
            if let Some(stack) = &mut self.stack {
                stack.cancel(id);
            }
            return;
        };
        let Some(event_tx) = self.inbound_tx.clone() else {
            return;
        };
        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(64);
        self.inbound_writers.insert(id, write_tx);
        tokio::spawn(async move {
            let stream =
                tokio::time::timeout(
                    Duration::from_secs(15),
                    tokio::net::TcpStream::connect(target),
                )
                .await;
            let Ok(Ok(stream)) = stream else {
                let _ = event_tx
                    .send(EngineEvent::InboundClosed { id })
                    .await;
                return;
            };
            let (mut read_half, mut write_half) =
                tokio::io::split(stream);
            let read_tx = event_tx.clone();
            let read_task = tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                loop {
                    match tokio::io::AsyncReadExt::read(
                        &mut read_half,
                        &mut buf,
                    )
                    .await
                    {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if read_tx
                                .send(EngineEvent::InboundData {
                                    id,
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
                let _ = read_tx
                    .send(EngineEvent::InboundClosed { id })
                    .await;
            });
            while let Some(data) = write_rx.recv().await {
                if tokio::io::AsyncWriteExt::write_all(
                    &mut write_half,
                    &data,
                )
                .await
                .is_err()
                {
                    break;
                }
            }
            let _ =
                tokio::io::AsyncWriteExt::shutdown(&mut write_half).await;
            read_task.abort();
        });
    }

    /// 推进栈并分发事件/出站包；返回本轮是否有
    /// 包或事件产出（tick 自适应间隔用）。
    async fn poll_stack(&mut self) -> bool {
        if self.stack.is_none() {
            return false;
        }
        let mut packets = std::mem::take(&mut self.poll_packets);
        let mut events = std::mem::take(&mut self.poll_events);
        if let Some(stack) = &mut self.stack {
            stack.poll_into(&mut packets, &mut events);
        }
        let had_activity = !packets.is_empty() || !events.is_empty();
        for event in events.drain(..) {
            match event {
                StackEvent::TcpConnected { id } => {
                    self.tcp_connected.insert(id, true);
                    (self.sink)(id, Event::Connected);
                }
                StackEvent::TcpAccepted { id, port, dst } => {
                    self.handle_inbound_accept(id, port, dst);
                }
                StackEvent::TcpData { id, data } => {
                    if let Some(writer) = self.inbound_writers.get(&id) {
                        let _ = writer.try_send(data);
                    } else {
                        (self.sink)(id, Event::Data(bytes::Bytes::from(data)));
                    }
                }
                StackEvent::TcpClosed { id } => {
                    self.forced_dst
                        .retain(|_, (cid, _, _)| *cid != id);
                    if self.inbound_writers.remove(&id).is_some() {
                        continue;
                    }
                    let was_connected =
                        self.tcp_connected.remove(&id).unwrap_or(false);
                    if was_connected {
                        (self.sink)(id, Event::Closed);
                    } else {
                        (self.sink)(
                            id,
                            Event::Error(
                                "tailscale TCP 连接失败（peer 不可达/握手超时/被拒）"
                                    .into(),
                            ),
                        );
                    }
                }
                StackEvent::TcpWritable { id } => {
                    (self.sink)(id, Event::Writable);
                }
                StackEvent::UdpData { id, data } => {
                    if let Some(pending) = self.dns_pending.remove(&id)
                    {
                        if let Some(stack) = &mut self.stack {
                            stack.cancel(id);
                        }
                        match crate::wireguard::parse_dns_response(
                            &data,
                            pending.query_id,
                        ) {
                            // qtype 已按 ip-version 选，响应
                            // 族不符（resolver 乱回）仍拒绝。
                            Some(ip)
                                if ip_version_allows(
                                    ip,
                                    &self.cfg.ip_version,
                                ) =>
                            {
                                Box::pin(self.connect_to_ip(
                                    pending.conn_id,
                                    ip,
                                    pending.target_port,
                                    pending.is_tcp,
                                    pending.via_peer,
                                ))
                                .await;
                            }
                            _ => {
                                (self.sink)(
                                    pending.conn_id,
                                    Event::Error(
                                        "tailscale 隧道内 DNS 解析无结果"
                                            .into(),
                                    ),
                                );
                            }
                        }
                    } else {
                        (self.sink)(id, Event::UdpData(bytes::Bytes::from(data)));
                    }
                }
            }
        }
        for packet in packets.drain(..) {
            let Some(dst) = ip_packet_dst(&packet) else {
                continue;
            };
            // Ponte 强制路由优先（DEVICE: 每连接指定
            // peer）；命中刷新时刻防长连接过期被清。
            let forced = match self.forced_dst.get_mut(&dst) {
                Some((_, key, at))
                    if at.elapsed() < Duration::from_secs(600) =>
                {
                    *at = Instant::now();
                    Some(*key)
                }
                Some(_) => {
                    self.forced_dst.remove(&dst);
                    None
                }
                None => None,
            };
            let Some(peer_key) = forced
                .or_else(|| route_to_peer(&self.routes_cache, dst))
            else {
                continue;
            };
            self.send_inner_to_peer(peer_key, packet).await;
        }
        self.poll_packets = packets;
        self.poll_events = events;
        had_activity
    }

    /// 内层 IP 包加密发往指定 peer：有会话直发（直连/DERP），
    /// 无会话排队（上限 64）并触发握手。栈出站与 UDP 转发
    /// 回复共用。
    async fn send_inner_to_peer(
        &mut self,
        peer_key: [u8; 32],
        packet: Vec<u8>,
    ) {
        let encrypted = {
            let Some(peer) = self.peers.get_mut(&peer_key) else {
                return;
            };
            peer.want_session = true;
            if peer.crypto.has_session() {
                peer.crypto.encrypt_transport(&packet).ok()
            } else {
                if peer.queued.len() < 64 {
                    peer.queued.push_back(packet);
                }
                None
            }
        };
        match encrypted {
            Some(wg_packet) => {
                self.send_to_peer(peer_key, wg_packet).await
            }
            None => self.ensure_peer_session(peer_key).await,
        }
    }

    /// 入站内层包 UDP 转发尝试：allow-peer-access 下目的为
    /// 本节点的转本机同端口服务，exit/子网路由目的转真实
    /// 目的。返回 true 表示已消费（转发或丢弃），false 交
    /// smoltcp 栈（TCP/ICMP、出站 UDP 会话回包等）。
    fn try_forward_udp_inbound(
        &mut self,
        peer_key: [u8; 32],
        packet: &[u8],
    ) -> bool {
        if !self.cfg.allow_peer_access
            && !self.cfg.advertise_exit_node
            && self.advertise_route_nets.is_empty()
        {
            return false;
        }
        let (self_v4, self_v6) = self.netmap.self_addresses();
        // 出站 UDP 会话回包（dst=本节点、元组与栈内连接
        // 对应）必须交栈交付，allow-peer-access 不得截走。
        if let UdpParse::Parsed(parsed) = parse_udp_packet(packet) {
            let is_self = self_v4.map(IpAddr::V4) == Some(parsed.dst)
                || self_v6.map(IpAddr::V6) == Some(parsed.dst);
            if is_self
                && self.stack.as_ref().is_some_and(|stack| {
                    stack.is_expected_udp_reply(
                        parsed.src,
                        parsed.src_port,
                        parsed.dst_port,
                    )
                })
            {
                return false;
            }
            // 源地址归属校验（防御纵深：handle_peer_packet
            // 的通用校验含默认路由，转发面须更严，见
            // peer_owns_source）。不归属直接丢弃（消费），
            // 不交栈、不建 flow。
            if !peer_owns_source(&self.netmap, peer_key, parsed.src) {
                return true;
            }
        }
        // 本机交付优先于 exit：目的为本节点时 exit 分类
        // 本就交回（NotConsumed），顺序只为语义清晰。
        let decision = match classify_udp_peer_access(
            packet,
            peer_key,
            self_v4,
            self_v6,
            self.cfg.allow_peer_access,
            &self.cfg.peer_ports,
        ) {
            UdpForwardDecision::NotConsumed => classify_udp_exit(
                packet,
                peer_key,
                self_v4,
                self_v6,
                self.cfg.advertise_exit_node,
                &self.advertise_route_nets,
                &self.routes_cache,
            ),
            decision => decision,
        };
        if ts_debug() {
            if let UdpParse::Parsed(parsed) =
                parse_udp_packet(packet)
            {
                eprintln!(
                    "[Orbit] ts udp inbound {}:{} -> {}:{} decision={}",
                    parsed.src,
                    parsed.src_port,
                    parsed.dst,
                    parsed.dst_port,
                    match &decision {
                        UdpForwardDecision::NotConsumed =>
                            "not-consumed",
                        UdpForwardDecision::Dropped => "dropped",
                        UdpForwardDecision::Forward { .. } =>
                            "forward",
                    }
                );
            }
        }
        let (key, target, payload) = match decision {
            UdpForwardDecision::NotConsumed => return false,
            UdpForwardDecision::Dropped => return true,
            UdpForwardDecision::Forward {
                key,
                target,
                payload,
            } => (key, target, payload),
        };
        let Some(event_tx) = self.inbound_tx.clone() else {
            return true;
        };
        // 已有 flow 直接入队；任务已死（Closed 丢失）则清表重建。
        // payload 以 Option 取放、失败从错误回收，零 clone。
        let mut payload = Some(payload);
        for _ in 0..2 {
            if let Some(flow) = self.udp_forward_flows.get_mut(&key) {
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
                        self.udp_forward_flows.remove(&key);
                        continue;
                    }
                }
            }
            // 新 flow：达上限淘汰最久未用（drop 其发送端，
            // 任务退出），保证并发与内存封顶且新 flow 可建。
            if self.udp_forward_flows.len() >= MAX_UDP_FORWARD_FLOWS {
                if let Some(oldest) = self
                    .udp_forward_flows
                    .iter()
                    .min_by_key(|(_, flow)| flow.last_seen)
                    .map(|(key, _)| *key)
                {
                    self.udp_forward_flows.remove(&oldest);
                }
            }
            let (tx, rx) =
                mpsc::channel::<Vec<u8>>(MAX_UDP_FORWARD_QUEUE);
            let flow_id = self.next_udp_forward_id;
            self.next_udp_forward_id =
                self.next_udp_forward_id.wrapping_add(1).max(1);
            // 首包先入队再 spawn，任务起来即可发出。
            let _ = tx.try_send(payload.take().unwrap());
            self.udp_forward_flows.insert(
                key,
                UdpForwardFlow {
                    id: flow_id,
                    tx,
                    last_seen: Instant::now(),
                },
            );
            tokio::spawn(udp_forward_flow_task(
                key,
                flow_id,
                target,
                rx,
                event_tx,
            ));
            return true;
        }
        true
    }

    async fn flush_peer_queue(&mut self, peer_key: [u8; 32]) {
        loop {
            let encrypted = {
                let Some(peer) = self.peers.get_mut(&peer_key) else {
                    return;
                };
                match peer.queued.pop_front() {
                    Some(packet) => {
                        peer.crypto.encrypt_transport(&packet).ok()
                    }
                    None => return,
                }
            };
            match encrypted {
                Some(wg_packet) => {
                    self.send_to_peer(peer_key, wg_packet).await
                }
                None => return,
            }
        }
    }

    async fn handle_udp_packet(
        &mut self,
        packet: Vec<u8>,
        addr: SocketAddr,
    ) {
        if is_stun_packet(&packet) {
            if let Some(txid) = self.stun_txid {
                if let Some(learned) =
                    stun_parse_response(&packet, &txid)
                {
                    if self.learned_endpoint != Some(learned) {
                        self.learned_endpoint = Some(learned);
                        self.send_endpoint_update();
                        self.send_call_me_maybe(learned).await;
                    }
                }
            }
            return;
        }
        self.handle_peer_packet(packet, None, Some(addr)).await;
    }

    async fn send_call_me_maybe(&mut self, endpoint: SocketAddr) {
        let peers: Vec<([u8; 32], [u8; 32], i64)> = self
            .peers
            .values()
            .filter(|p| p.want_session)
            .filter_map(|p| {
                p.node
                    .disco_key
                    .map(|d| (p.node.node_key, d, p.node.home_derp))
            })
            .collect();
        for (peer_key, disco_key, home_derp) in peers {
            let packet = disco_encode(
                &self.identity.disco_private,
                &disco_key,
                &DiscoMessage::CallMeMaybe {
                    endpoints: vec![endpoint],
                },
            );
            self.send_via_derp(peer_key, home_derp, packet).await;
        }
    }

    /// 处理来自 peer 的包（直连 UDP 或 DERP）：
    /// disco / WG initiation/response/cookie/transport。
    async fn handle_peer_packet(
        &mut self,
        packet: Vec<u8>,
        via_derp_src: Option<[u8; 32]>,
        direct_addr: Option<SocketAddr>,
    ) {
        if is_disco_packet(&packet) {
            self.handle_disco(packet, via_derp_src, direct_addr)
                .await;
            return;
        }
        if packet.is_empty() {
            return;
        }
        match packet[0] {
            MSG_INITIATION => {
                // iter_mut 直试，不再每包 collect 全部 peer key。
                let mut found = None;
                for (key, peer) in self.peers.iter_mut() {
                    if let Ok(response) =
                        peer.crypto.handle_initiation(&packet)
                    {
                        if let Some(addr) = direct_addr {
                            peer.direct_endpoint = Some(addr);
                        }
                        found = Some((*key, response));
                        break;
                    }
                }
                if let Some((key, response)) = found {
                    self.reply_to_peer(
                        key,
                        response,
                        via_derp_src,
                        direct_addr,
                    )
                    .await;
                }
            }
            MSG_RESPONSE => {
                let mut found = None;
                for (key, peer) in self.peers.iter_mut() {
                    if peer.crypto.handle_response(&packet).is_ok() {
                        if let Some(addr) = direct_addr {
                            peer.direct_endpoint = Some(addr);
                        }
                        found = Some(*key);
                        break;
                    }
                }
                if let Some(key) = found {
                    self.flush_peer_queue(key).await;
                    self.poll_stack().await;
                }
            }
            MSG_COOKIE => {
                for peer in self.peers.values_mut() {
                    if peer.crypto.handle_cookie(&packet).is_ok() {
                        break;
                    }
                }
            }
            MSG_TRANSPORT => {
                let mut found = None;
                for (key, peer) in self.peers.iter_mut() {
                    if let Ok(plain) =
                        peer.crypto.decrypt_transport(&packet)
                    {
                        if let Some(addr) = direct_addr {
                            peer.direct_endpoint = Some(addr);
                        }
                        found = Some((*key, plain));
                        break;
                    }
                }
                if let Some((key, plain)) = found {
                    if plain.is_empty() {
                        return; // keepalive
                    }
                    // 入站源地址校验：须在 peer 地址/路由内。
                    if let Some(src) = ip_packet_src(&plain) {
                        let allowed =
                            route_to_peer(&self.routes_cache, src)
                                == Some(key)
                                || self
                                    .peers
                                    .get(&key)
                                    .map(|p| {
                                        p.node.allowed_ips.iter().any(
                                            |net| net.contains(src),
                                        )
                                    })
                                    .unwrap_or(false);
                        if !allowed {
                            return;
                        }
                    }
                    // 入站 UDP 转发优先于入栈：exit/子网路由
                    // 目的与 allow-peer 本机目的都不进
                    // smoltcp（any_ip 只终结 TCP SYN，栈内
                    // 无 UDP 监听，入栈只会被丢弃；出站 UDP
                    // 回包在 try_forward 内识别后交栈）。
                    if self.try_forward_udp_inbound(key, &plain) {
                        return;
                    }
                    if let Some(stack) = &mut self.stack {
                        stack.input_packet(plain);
                    }
                    self.poll_stack().await;
                }
            }
            _ => {}
        }
    }

    async fn reply_to_peer(
        &mut self,
        peer_key: [u8; 32],
        packet: Vec<u8>,
        via_derp_src: Option<[u8; 32]>,
        direct_addr: Option<SocketAddr>,
    ) {
        if let (Some(socket), Some(addr)) =
            (&self.udp_socket, direct_addr)
        {
            if !self.cfg.derp_only {
                let _ = socket.send_to(&packet, addr).await;
                return;
            }
        }
        if via_derp_src.is_some() {
            let home_derp = self
                .peers
                .get(&peer_key)
                .map(|p| p.node.home_derp)
                .unwrap_or(0);
            self.send_via_derp(peer_key, home_derp, packet).await;
        }
    }

    async fn handle_disco(
        &mut self,
        packet: Vec<u8>,
        via_derp_src: Option<[u8; 32]>,
        direct_addr: Option<SocketAddr>,
    ) {
        let Ok((sender_disco, message)) =
            disco_decode(&self.identity.disco_private, &packet)
        else {
            return;
        };
        // 由 disco 公钥找 peer。
        let peer_key = self
            .peers
            .values()
            .find(|p| p.node.disco_key == Some(sender_disco))
            .map(|p| p.node.node_key);
        match message {
            DiscoMessage::Ping { txid, .. } => {
                // 沿来路回 pong，源地址为对方看到的我们。
                let seen = direct_addr.unwrap_or_else(|| {
                    SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(127, 3, 3, 40)),
                        self.home_derp as u16,
                    )
                });
                let pong = disco_encode(
                    &self.identity.disco_private,
                    &sender_disco,
                    &DiscoMessage::Pong { txid, addr: seen },
                );
                if let Some(key) = peer_key {
                    self.reply_to_peer(
                        key,
                        pong,
                        via_derp_src,
                        direct_addr,
                    )
                    .await;
                }
            }
            DiscoMessage::Pong { .. } => {
                if let (Some(key), Some(addr)) = (peer_key, direct_addr)
                {
                    if let Some(peer) = self.peers.get_mut(&key) {
                        peer.direct_endpoint = Some(addr);
                    }
                    // 直连路径确认：补发握手走直连。
                    let needs = self
                        .peers
                        .get(&key)
                        .map(|p| {
                            p.want_session && !p.crypto.has_session()
                        })
                        .unwrap_or(false);
                    if needs {
                        self.initiate_handshake(key, true).await;
                    }
                }
            }
            DiscoMessage::CallMeMaybe { endpoints } => {
                // 只接受经 DERP 的 CallMeMaybe（防伪造）。
                if via_derp_src.is_none() {
                    return;
                }
                if let Some(key) = peer_key {
                    if let Some(peer) = self.peers.get_mut(&key) {
                        for addr in endpoints {
                            if !peer
                                .candidate_endpoints
                                .contains(&addr)
                            {
                                // 封顶防对端反复
                                // CallMeMaybe 灌入无界
                                // 候选地址常驻；满淘汰最旧。
                                if peer.candidate_endpoints.len()
                                    >= MAX_CANDIDATE_ENDPOINTS
                                {
                                    peer.candidate_endpoints
                                        .remove(0);
                                }
                                peer.candidate_endpoints
                                    .push(addr);
                            }
                        }
                    }
                    let needs = self
                        .peers
                        .get(&key)
                        .map(|p| {
                            p.want_session && !p.crypto.has_session()
                        })
                        .unwrap_or(false);
                    if needs {
                        self.initiate_handshake(key, true).await;
                    }
                }
            }
        }
    }

    async fn maybe_stun(&mut self) {
        if self.cfg.derp_only || self.udp_socket.is_none() {
            return;
        }
        if let Some(last) = self.last_stun {
            if last.elapsed() < Duration::from_secs(60) {
                return;
            }
        }
        // 向 home region 的 DERP 节点 STUN 端口探测。
        let target = self
            .netmap
            .derp_regions
            .get(&self.home_derp)
            .and_then(|region| region.nodes.first())
            .map(|node| {
                (
                    if !node.host_name.is_empty() {
                        node.host_name.clone()
                    } else {
                        node.ipv4.clone()
                    },
                    if node.stun_port != 0 {
                        node.stun_port
                    } else {
                        3478
                    },
                )
            });
        let Some((host, port)) = target else {
            return;
        };
        if host.is_empty() {
            return;
        }
        let Ok(mut addrs) =
            tokio::net::lookup_host((host.as_str(), port)).await
        else {
            return;
        };
        let Some(addr) = addrs.next() else {
            return;
        };
        let mut txid = [0u8; 12];
        txid.copy_from_slice(&crate::random_bytes(12));
        self.stun_txid = Some(txid);
        self.last_stun = Some(Instant::now());
        if let Some(socket) = &self.udp_socket {
            let _ = socket
                .send_to(&stun_binding_request(&txid), addr)
                .await;
        }
    }

    async fn maintenance(
        &mut self,
        event_tx: &mpsc::Sender<EngineEvent>,
    ) {
        // 未就绪命令超时。
        if !self.ready() {
            let now = Instant::now();
            let mut expired = Vec::new();
            self.pending_cmds.retain(|(at, cmd)| {
                if now.duration_since(*at)
                    > Duration::from_secs(25)
                {
                    expired.push(match cmd {
                        TsCmd::ConnectTcp { conn_id, .. } => {
                            Some(*conn_id)
                        }
                        TsCmd::OpenUdp { conn_id, .. } => {
                            Some(*conn_id)
                        }
                        _ => None,
                    });
                    false
                } else {
                    true
                }
            });
            for conn_id in expired.into_iter().flatten() {
                (self.sink)(
                    conn_id,
                    Event::Error(format!(
                        "tailscale 控制面连接超时{}",
                        self.control_error
                            .as_ref()
                            .map(|e| format!("：{e}"))
                            .unwrap_or_default()
                    )),
                );
            }
        }
        // DNS 超时。
        let now = Instant::now();
        let expired_dns: Vec<u64> = self
            .dns_pending
            .iter()
            .filter(|(_, p)| p.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in expired_dns {
            if let Some(pending) = self.dns_pending.remove(&id) {
                if let Some(stack) = &mut self.stack {
                    stack.cancel(id);
                }
                (self.sink)(
                    pending.conn_id,
                    Event::Error("tailscale 隧道内 DNS 超时".into()),
                );
            }
        }
        // UDP 转发 flow 兜底回收：任务 idle 自退并通知清表，
        // 此处防 Closed 事件因通道满丢失后表项残留。
        self.udp_forward_flows.retain(|_, flow| {
            flow.last_seen.elapsed() < UDP_FORWARD_IDLE + Duration::from_secs(30)
        });
        self.ensure_derp(event_tx);
        self.maybe_stun().await;
        // 握手重试 / rekey。
        let keys: Vec<[u8; 32]> = self.peers.keys().copied().collect();
        for key in keys {
            let action = {
                let Some(peer) = self.peers.get(&key) else {
                    continue;
                };
                if !peer.want_session {
                    None
                } else if !peer.crypto.has_session() {
                    Some(false)
                } else if peer
                    .crypto
                    .session_age_secs()
                    .map(|age| age >= 120)
                    .unwrap_or(false)
                    && peer.crypto.is_initiator_session()
                {
                    Some(true)
                } else {
                    None
                }
            };
            if let Some(force) = action {
                self.initiate_handshake(key, force).await;
            }
        }
    }
}


// MARK: - 入站 UDP 转发（exit / 子网路由 / allow-peer 本机交付）
//
// 数据路径：peer 经 WG（直连 UDP 或 DERP）发来内层 IP 包，
// 解密后若为 UDP，则不进 smoltcp 栈（出站 UDP 会话回包
// 除外，见 try_forward_udp_inbound），而是按目的分流：
// - 目的为本节点 tailnet IP 且 allow-peer-access 开启：
//   转本机回环同端口 UDP 服务（任意端口，与入站 TCP 的
//   固定监听端口集不同，UDP 无需预建监听 socket）；
// - 目的非本节点且 advertise-exit-node 或落在
//   advertise-routes 内：转真实目的。
// 两类都按 (peer, src, src_port, dst, dst_port) 建真实
// UDP socket（connect 到目标，内核做 NAT）转发 payload；
// 回复合成为内层 IP/UDP 包（src=原目的、dst=原 peer
// 地址），经同一 peer 的 WG 会话加密后走直连/DERP 回去。
// 本机交付时 key.dst 保留 tailnet IP，peer 看到的回复源
// 即本节点 tailnet IP:同端口；本机服务看到的源为回环
// 临时端口（与入站 TCP 转发一致，不透传 peer 地址）。
//
// 内存/并发上限（iOS 隧道扩展 ~50MB 预算）：
// - flow 数 <= MAX_UDP_FORWARD_FLOWS，满时淘汰最久未用 flow；
// - 每 flow 出站队列 MAX_UDP_FORWARD_QUEUE 包，满则丢包（UDP 语义）；
// - 单包 payload <= MAX_UDP_FORWARD_PAYLOAD，超限丢弃、不做
//   IP 分片/重组（分片入站包同样丢弃）；
// - flow idle UDP_FORWARD_IDLE 后回收 socket 与任务；
// - 回复经引擎事件通道 try_send，通道满丢包不阻塞 flow 任务。
// 最坏驻留约 128 * (队列 16*2KiB + 接收缓冲 2KiB) ≈ 4.3MB。

const MAX_UDP_FORWARD_FLOWS: usize = 128;
const MAX_UDP_FORWARD_QUEUE: usize = 16;
const MAX_UDP_FORWARD_PAYLOAD: usize = 2048;
const UDP_FORWARD_IDLE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpForwardKey {
    peer_key: [u8; 32],
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
}

struct UdpForwardFlow {
    id: u64,
    tx: mpsc::Sender<Vec<u8>>,
    last_seen: Instant,
}

enum UdpForwardDecision {
    /// 不属本类转发（TCP/ICMP/目的不匹配/已有 peer 路由
    /// 等），交回下一级分类或 smoltcp 栈处理。
    NotConsumed,
    /// 属于本类转发范围但包无效/超限/地址被禁：丢弃，
    /// 不交栈（避免伪造目的绕到本机服务）。
    Dropped,
    Forward {
        key: UdpForwardKey,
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
            let frag =
                u16::from_be_bytes([packet[6], packet[7]]);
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
/// 即丢弃（目的为回环等于绕过 allow-peer-access 直摸
/// 本机服务；广播/组播不做本机交付与 exit 转发）。
fn is_blocked_udp_addr(ip: IpAddr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
}

/// allow-peer-access 本机 UDP 交付分类：目的为本节点
/// tailnet IP 时转回环同端口。未开启或目的非本节点交回
/// exit 分类；开启时回环/广播/组播目的与伪造源（回环/
/// 广播/组播/未指定/冒充本节点）直接丢弃，不交栈。
/// 出站 UDP 回包的识别在引擎层先于本分类完成。
fn classify_udp_peer_access(
    packet: &[u8],
    peer_key: [u8; 32],
    self_v4: Option<Ipv4Addr>,
    self_v6: Option<Ipv6Addr>,
    allow_peer_access: bool,
    peer_ports: &[u16],
) -> UdpForwardDecision {
    if !allow_peer_access {
        return UdpForwardDecision::NotConsumed;
    }
    let is_self = |ip: IpAddr| {
        self_v4.map(IpAddr::V4) == Some(ip)
            || self_v6.map(IpAddr::V6) == Some(ip)
    };
    let parsed = match parse_udp_packet(packet) {
        UdpParse::NotUdp => return UdpForwardDecision::NotConsumed,
        UdpParse::Invalid => {
            // 无效 UDP（分片/checksum/长度）：目的为本节点
            // 或被禁地址时截断丢弃，其余交 exit 分类裁决。
            return match ip_packet_dst(packet) {
                Some(dst) if is_self(dst) || is_blocked_udp_addr(dst) => {
                    UdpForwardDecision::Dropped
                }
                _ => UdpForwardDecision::NotConsumed,
            };
        }
        UdpParse::Parsed(parsed) => parsed,
    };
    if !is_self(parsed.dst) {
        if is_blocked_udp_addr(parsed.dst) {
            return UdpForwardDecision::Dropped;
        }
        return UdpForwardDecision::NotConsumed;
    }
    if is_blocked_udp_addr(parsed.src) || is_self(parsed.src) {
        return UdpForwardDecision::Dropped;
    }
    // 配置了直通端口时，UDP 本机交付同样只放行列表内
    // 端口（未配置保持原有全端口语义）。
    if !peer_ports.is_empty()
        && !peer_ports.contains(&parsed.dst_port)
    {
        return UdpForwardDecision::Dropped;
    }
    if parsed.payload.len() > MAX_UDP_FORWARD_PAYLOAD {
        return UdpForwardDecision::Dropped;
    }
    let local: IpAddr = if parsed.dst.is_ipv6() {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };
    UdpForwardDecision::Forward {
        key: UdpForwardKey {
            peer_key,
            src: parsed.src,
            src_port: parsed.src_port,
            dst: parsed.dst,
            dst_port: parsed.dst_port,
        },
        target: SocketAddr::new(local, parsed.dst_port),
        payload: parsed.payload.to_vec(),
    }
}

/// exit 转发分类。`routes` 为路由表缓存：目的已有更具体
/// （前缀 >0）的 peer 路由时交回栈走 peer，不当 exit 目的；
/// 默认路由（前缀 0，选中出口节点）不算。
fn classify_udp_exit(
    packet: &[u8],
    peer_key: [u8; 32],
    self_v4: Option<Ipv4Addr>,
    self_v6: Option<Ipv6Addr>,
    advertise_exit_node: bool,
    advertise_route_nets: &[IpNet],
    routes: &[(IpNet, [u8; 32])],
) -> UdpForwardDecision {
    let parsed = match parse_udp_packet(packet) {
        UdpParse::NotUdp => return UdpForwardDecision::NotConsumed,
        UdpParse::Invalid => {
            // 无效 UDP：仅当本节点在做 exit/子网转发时才
            // 截断丢弃，否则交栈按原有语义处理。
            if advertise_exit_node || !advertise_route_nets.is_empty()
            {
                return UdpForwardDecision::Dropped;
            }
            return UdpForwardDecision::NotConsumed;
        }
        UdpParse::Parsed(parsed) => parsed,
    };
    let is_self = self_v4.map(IpAddr::V4) == Some(parsed.dst)
        || self_v6.map(IpAddr::V6) == Some(parsed.dst);
    if is_self {
        // 本节点目的不走 exit：allow-peer-access 开启时已
        // 在 classify_udp_peer_access 消费，未开启交栈
        // （栈无 UDP 监听 socket 时自然丢弃）。
        return UdpForwardDecision::NotConsumed;
    }
    let in_advertise_routes = advertise_route_nets
        .iter()
        .any(|net| net.contains(parsed.dst));
    if !advertise_exit_node && !in_advertise_routes {
        return UdpForwardDecision::NotConsumed;
    }
    // 目的已有具体 peer 路由（peer 地址/accept-routes 子网）：
    // 应经 peer 转发而非本机出口。
    let has_peer_route = routes
        .iter()
        .any(|(net, _)| net.prefix > 0 && net.contains(parsed.dst));
    if has_peer_route && !in_advertise_routes {
        return UdpForwardDecision::NotConsumed;
    }
    // 禁止借 exit 摸到本机回环/广播/组播/未指定地址：
    // 回环目的等于绕过 allow-peer-access 访问本机服务；
    // 源为被禁地址同样丢弃（伪造源）。
    if is_blocked_udp_addr(parsed.dst)
        || is_blocked_udp_addr(parsed.src)
    {
        return UdpForwardDecision::Dropped;
    }
    if parsed.payload.len() > MAX_UDP_FORWARD_PAYLOAD {
        return UdpForwardDecision::Dropped;
    }
    UdpForwardDecision::Forward {
        key: UdpForwardKey {
            peer_key,
            src: parsed.src,
            src_port: parsed.src_port,
            dst: parsed.dst,
            dst_port: parsed.dst_port,
        },
        target: SocketAddr::new(parsed.dst, parsed.dst_port),
        payload: parsed.payload.to_vec(),
    }
}

/// 单个 UDP 转发 flow 任务：真实 socket connect 到目的
/// （exit 为真实目的、allow-peer 为回环同端口），
/// 双向转发；idle 超时/错误/引擎回收（rx 关闭）时退出并
/// 通知引擎清表。回复 try_send 进引擎事件通道，满则丢包。
async fn udp_forward_flow_task(
    key: UdpForwardKey,
    flow_id: u64,
    target: SocketAddr,
    mut rx: mpsc::Receiver<Vec<u8>>,
    event_tx: mpsc::Sender<EngineEvent>,
) {
    // allow-peer 本机交付目标为回环：socket 同样绑回环，
    // 源地址确定为回环临时端口且不对外暴露；exit 目标
    // 绑通配由内核选源。
    let bind: SocketAddr = match (target.is_ipv6(), target.ip().is_loopback())
    {
        (true, true) => "[::1]:0".parse().unwrap(),
        (true, false) => "[::]:0".parse().unwrap(),
        (false, true) => "127.0.0.1:0".parse().unwrap(),
        (false, false) => "0.0.0.0:0".parse().unwrap(),
    };
    let socket = match tokio::net::UdpSocket::bind(bind).await {
        Ok(socket) => socket,
        Err(e) => {
            eprintln!(
                "[Orbit] tailscale UDP 转发 socket 绑定失败 {bind} -> {target}：{e}"
            );
            let _ = event_tx
                .try_send(EngineEvent::UdpForwardClosed { key, flow_id });
            return;
        }
    };
    if let Err(e) = socket.connect(target).await {
        eprintln!(
            "[Orbit] tailscale UDP 转发 connect 失败 {target}：{e}"
        );
        let _ = event_tx
            .try_send(EngineEvent::UdpForwardClosed { key, flow_id });
        return;
    }
    if ts_debug() {
        eprintln!(
            "[Orbit] ts udp forward flow {}:{} -> {target} via {:?}",
            key.src,
            key.src_port,
            socket.local_addr()
        );
    }
    let mut buf = vec![0u8; MAX_UDP_FORWARD_PAYLOAD + 1];
    let mut last_activity = Instant::now();
    loop {
        let idle_left =
            UDP_FORWARD_IDLE.saturating_sub(last_activity.elapsed());
        if idle_left.is_zero() {
            break;
        }
        tokio::select! {
            payload = rx.recv() => {
                match payload {
                    Some(payload) => {
                        last_activity = Instant::now();
                        if let Err(e) =
                            socket.send(&payload).await
                        {
                            eprintln!(
                                "[Orbit] tailscale UDP 转发发送失败 {target}：{e}"
                            );
                            break;
                        }
                    }
                    None => break,
                }
            }
            recv = socket.recv(&mut buf) => {
                match recv {
                    Ok(n) if n <= MAX_UDP_FORWARD_PAYLOAD => {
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
                                EngineEvent::UdpForwardReply { key, packet },
                            );
                        }
                    }
                    // 超限回复截断即丢弃（不转发残包）；错误
                    // （如 ICMP port unreachable）结束 flow，
                    // 下一包重建。
                    Ok(_) => {
                        last_activity = Instant::now();
                    }
                    Err(e) => {
                        if ts_debug() {
                            eprintln!(
                                "[Orbit] ts udp forward recv err {target}：{e}"
                            );
                        }
                        break;
                    }
                }
            }
            _ = tokio::time::sleep(idle_left) => break,
        }
    }
    let _ = event_tx
        .try_send(EngineEvent::UdpForwardClosed { key, flow_id });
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
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[24..40]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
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
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// 控制面任务：连接 -> 注册 -> map 流，断线指数退避重连；
/// endpoint/PreferredDERP 更新经非流式 map 请求上报。
async fn control_task(
    cfg: NodeConfig,
    identity: Identity,
    event_tx: mpsc::Sender<EngineEvent>,
    mut update_rx: mpsc::Receiver<(Vec<String>, i64)>,
) {
    let mut backoff = Duration::from_secs(2);
    let mut registered = false;
    let mut endpoints: Vec<String> = Vec::new();
    let mut preferred_derp: i64 = 0;
    loop {
        match connect_control(&cfg, &identity).await {
            Ok(control) => {
                let register_result = if registered
                    && cfg.auth_key.is_empty()
                {
                    Ok(())
                } else {
                    control.register(&cfg, &identity, Some(&event_tx)).await
                };
                match register_result {
                    Ok(()) => {
                        registered = true;
                        backoff = Duration::from_secs(2);
                        match control
                            .map_stream(
                                &cfg,
                                &identity,
                                &endpoints,
                                preferred_derp,
                            )
                            .await
                        {
                            Ok(mut recv) => {
                                let mut decoder =
                                    MapFrameDecoder::new();
                                loop {
                                    tokio::select! {
                                        data = recv.data() => {
                                            match data {
                                                Some(Ok(chunk)) => {
                                                    let len = chunk.len();
                                                    let _ = recv.flow_control()
                                                        .release_capacity(len);
                                                    match decoder.push(&chunk) {
                                                        Ok(frames) => {
                                                            for frame in frames {
                                                                if event_tx.send(
                                                                    EngineEvent::MapFrame(frame),
                                                                ).await.is_err() {
                                                                    return;
                                                                }
                                                            }
                                                        }
                                                        Err(e) => {
                                                            let _ = event_tx.send(
                                                                EngineEvent::ControlError(e),
                                                            ).await;
                                                            break;
                                                        }
                                                    }
                                                }
                                                _ => break,
                                            }
                                        }
                                        update = update_rx.recv() => {
                                            match update {
                                                Some((new_endpoints, new_derp)) => {
                                                    endpoints = new_endpoints;
                                                    preferred_derp = new_derp;
                                                    let _ = control.post_json(
                                                        "/machine/map",
                                                        &build_map_request(
                                                            &cfg, &identity,
                                                            false, true,
                                                            &endpoints,
                                                            preferred_derp,
                                                        ),
                                                    ).await;
                                                }
                                                None => return,
                                            }
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                let _ = event_tx
                                    .send(EngineEvent::ControlError(e))
                                    .await;
                            }
                        }
                    }
                    Err(e) => {
                        let _ = event_tx
                            .send(EngineEvent::ControlError(e))
                            .await;
                        // 注册失败（如 auth key 无效）退避更久，
                        // 避免打爆控制面。
                        backoff = Duration::from_secs(30);
                    }
                }
            }
            Err(e) => {
                let _ = event_tx
                    .send(EngineEvent::ControlError(e))
                    .await;
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(60));
    }
}

impl ControlConn {
    pub async fn map_stream(
        &self,
        cfg: &NodeConfig,
        identity: &Identity,
        endpoints: &[String],
        preferred_derp: i64,
    ) -> Result<h2::RecvStream, String> {
        let (status, recv) = self
            .post_stream(
                "/machine/map",
                &build_map_request(
                    cfg,
                    identity,
                    true,
                    false,
                    endpoints,
                    preferred_derp,
                ),
            )
            .await?;
        if status != 200 {
            return Err(format!(
                "tailscale /machine/map 返回 HTTP {status}"
            ));
        }
        Ok(recv)
    }
}

#[cfg(test)]
mod magicsock_tests {
    use super::*;

    #[test]
    fn path_scoring_and_ranking() {
        let relay = PathCandidate {
            addr: None,
            kind: PathKind::Relay,
            rtt_ms: Some(20),
            last_seen_secs_ago: 0,
            loss_percent: 0,
        };
        let host = PathCandidate {
            addr: Some("192.168.1.5:41641".parse().unwrap()),
            kind: PathKind::Host,
            rtt_ms: Some(80),
            last_seen_secs_ago: 0,
            loss_percent: 0,
        };
        let candidates = vec![relay, host];
        assert_eq!(
            best_path(&candidates).unwrap().kind,
            PathKind::Host
        );
        let ranked = rank_candidates(
            &[
                "8.8.8.8:41641".parse().unwrap(),
                "192.168.1.5:41641".parse().unwrap(),
            ],
            None,
            None,
        );
        assert_eq!(ranked[0].ip().to_string(), "192.168.1.5");
    }

    #[test]
    fn nat_classify_and_birthday_ports() {
        let same: Vec<SocketAddr> = vec![
            "1.2.3.4:5000".parse().unwrap(),
            "1.2.3.4:5000".parse().unwrap(),
        ];
        assert_eq!(
            classify_nat(&same),
            NatMapping::EndpointIndependent
        );
        let diff: Vec<SocketAddr> = vec![
            "1.2.3.4:5000".parse().unwrap(),
            "1.2.3.4:5001".parse().unwrap(),
        ];
        assert_eq!(classify_nat(&diff), NatMapping::EndpointDependent);
        let ports = birthday_probe_ports(5000, 16);
        assert_eq!(ports.len(), 16);
        assert!(ports.iter().all(|p| *p >= 1024));
        assert_eq!(ports, birthday_probe_ports(5000, 16));
    }

    #[test]
    fn hostinfo_routable_ips() {
        let mut cfg = NodeConfig::default();
        cfg.advertise_routes = vec!["192.168.50.0/24".into()];
        cfg.advertise_exit_node = true;
        let info = hostinfo(&cfg, 1);
        let routable = info["RoutableIPs"].as_array().unwrap();
        assert_eq!(routable.len(), 3);
        assert!(routable.iter().any(|v| v == "0.0.0.0/0"));
    }
}

#[cfg(test)]
mod udp_forward_tests {
    use super::*;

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
        advertise_exit_node: bool,
    ) -> UdpForwardDecision {
        classify_udp_exit(
            packet,
            [7u8; 32],
            Some("100.64.0.1".parse().unwrap()),
            Some("fd7a:115c:a1e0::1".parse().unwrap()),
            advertise_exit_node,
            &[],
            &[],
        )
    }

    #[test]
    fn classify_forward_and_reply_roundtrip_v4() {
        let packet =
            v4_packet("100.64.0.2", 53000, "8.8.8.8", 53, b"query");
        match classify(&packet, true) {
            UdpForwardDecision::Forward {
                key,
                target,
                payload,
            } => {
                assert_eq!(target, "8.8.8.8:53".parse().unwrap());
                assert_eq!(payload, b"query");
                assert_eq!(key.src_port, 53000);
            }
            _ => panic!("应为 Forward"),
        }
        // 回复包：src/dst 对调，解析校验 checksum 通过。
        let reply =
            v4_packet("8.8.8.8", 53, "100.64.0.2", 53000, b"answer");
        match parse_udp_packet(&reply) {
            UdpParse::Parsed(parsed) => {
                assert_eq!(parsed.src, "8.8.8.8".parse::<IpAddr>().unwrap());
                assert_eq!(parsed.dst_port, 53000);
                assert_eq!(parsed.payload, b"answer");
            }
            _ => panic!("回复包应可解析"),
        }
    }

    #[test]
    fn classify_forward_v6() {
        let packet = build_udp_ip_packet(
            "fd7a:115c:a1e0::2".parse().unwrap(),
            12345,
            "2001:4860:4860::8888".parse().unwrap(),
            53,
            b"v6query",
        );
        match classify(&packet, true) {
            UdpForwardDecision::Forward { target, payload, .. } => {
                assert_eq!(target.port(), 53);
                assert!(target.is_ipv6());
                assert_eq!(payload, b"v6query");
            }
            _ => panic!("v6 应为 Forward"),
        }
        // v6 回复包 checksum 校验通过。
        let reply = build_udp_ip_packet(
            "2001:4860:4860::8888".parse().unwrap(),
            53,
            "fd7a:115c:a1e0::2".parse().unwrap(),
            12345,
            b"v6answer",
        );
        assert!(matches!(
            parse_udp_packet(&reply),
            UdpParse::Parsed(_)
        ));
    }

    #[test]
    fn classify_dropped_and_not_consumed() {
        // 回环目的：借 exit 摸本机服务，丢弃。
        let packet =
            v4_packet("100.64.0.2", 1000, "127.0.0.1", 53, b"x");
        assert!(matches!(
            classify(&packet, true),
            UdpForwardDecision::Dropped
        ));
        // 超限 payload 丢弃。
        let big = vec![0u8; MAX_UDP_FORWARD_PAYLOAD + 1];
        let packet =
            v4_packet("100.64.0.2", 1000, "8.8.8.8", 53, &big);
        assert!(matches!(
            classify(&packet, true),
            UdpForwardDecision::Dropped
        ));
        // 分片包丢弃。
        let mut packet =
            v4_packet("100.64.0.2", 1000, "8.8.8.8", 53, b"x");
        packet[6] |= 0x20; // MF
        assert!(matches!(
            classify(&packet, true),
            UdpForwardDecision::Dropped
        ));
        // checksum 损坏丢弃。
        let mut packet =
            v4_packet("100.64.0.2", 1000, "8.8.8.8", 53, b"x");
        let last = packet.len() - 1;
        packet[last] ^= 0xff;
        assert!(matches!(
            classify(&packet, true),
            UdpForwardDecision::Dropped
        ));
        // 本节点目的交栈。
        let packet =
            v4_packet("100.64.0.2", 1000, "100.64.0.1", 53, b"x");
        assert!(matches!(
            classify(&packet, true),
            UdpForwardDecision::NotConsumed
        ));
        // 未 advertise exit 交栈。
        let packet =
            v4_packet("100.64.0.2", 1000, "8.8.8.8", 53, b"x");
        assert!(matches!(
            classify(&packet, false),
            UdpForwardDecision::NotConsumed
        ));
        // 目的已有具体 peer 路由交栈。
        let routes = vec![(
            IpNet::parse("100.64.0.3/32").unwrap(),
            [9u8; 32],
        )];
        let packet =
            v4_packet("100.64.0.2", 1000, "100.64.0.3", 53, b"x");
        assert!(matches!(
            classify_udp_exit(
                &packet,
                [7u8; 32],
                Some("100.64.0.1".parse().unwrap()),
                None,
                true,
                &[],
                &routes,
            ),
            UdpForwardDecision::NotConsumed
        ));
        // advertise-routes 命中才转发，未命中交栈。
        let nets = vec![IpNet::parse("192.168.50.0/24").unwrap()];
        let packet =
            v4_packet("100.64.0.2", 1000, "192.168.50.9", 53, b"x");
        assert!(matches!(
            classify_udp_exit(
                &packet,
                [7u8; 32],
                Some("100.64.0.1".parse().unwrap()),
                None,
                false,
                &nets,
                &[],
            ),
            UdpForwardDecision::Forward { .. }
        ));
        let packet =
            v4_packet("100.64.0.2", 1000, "8.8.8.8", 53, b"x");
        assert!(matches!(
            classify_udp_exit(
                &packet,
                [7u8; 32],
                Some("100.64.0.1".parse().unwrap()),
                None,
                false,
                &nets,
                &[],
            ),
            UdpForwardDecision::NotConsumed
        ));
    }

    #[tokio::test]
    async fn flow_task_loopback_echo() {
        // 环境预检：UDP loopback 回包不可用（沙箱限制）时
        // 跳过，CI/真机正常执行（与 wireguard 回环测试同式）。
        if let Ok(probe) =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await
        {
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
                eprintln!("UDP loopback 不可用，跳过 flow echo 测试");
                return;
            }
        }
        // 真实 UDP echo 服务（回环）。
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = echo.recv_from(&mut buf).await
                else {
                    break;
                };
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let key = UdpForwardKey {
            peer_key: [7u8; 32],
            src: "100.64.0.2".parse().unwrap(),
            src_port: 53000,
            dst: echo_addr.ip(),
            dst_port: echo_addr.port(),
        };
        let (event_tx, mut event_rx) =
            mpsc::channel::<EngineEvent>(16);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(4);
        let task = tokio::spawn(udp_forward_flow_task(
            key, 1, echo_addr, rx, event_tx,
        ));
        tx.send(b"ping-exit".to_vec()).await.unwrap();
        let event = tokio::time::timeout(
            Duration::from_secs(2),
            event_rx.recv(),
        )
        .await
        .expect("回复超时")
        .expect("事件通道关闭");
        match event {
            EngineEvent::UdpForwardReply { key: reply_key, packet } => {
                assert_eq!(reply_key, key);
                match parse_udp_packet(&packet) {
                    UdpParse::Parsed(parsed) => {
                        assert_eq!(parsed.src, echo_addr.ip());
                        assert_eq!(parsed.src_port, echo_addr.port());
                        assert_eq!(
                            parsed.dst,
                            "100.64.0.2".parse::<IpAddr>().unwrap()
                        );
                        assert_eq!(parsed.dst_port, 53000);
                        assert_eq!(parsed.payload, b"ping-exit");
                    }
                    _ => panic!("回复包应可解析"),
                }
            }
            _ => panic!("应为 UdpForwardReply"),
        }
        drop(tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("flow 任务未退出");
    }

    #[tokio::test]
    async fn flow_cap_evicts_oldest() {
        let mut cfg = NodeConfig::default();
        cfg.auth_key = "test-key".into();
        cfg.accept_dns = true;
        cfg.advertise_exit_node = true;
        let sink: EventSink = Arc::new(|_, _| {});
        let mut engine = TsEngine::new(cfg, sink).unwrap();
        engine.netmap.peers.push(PeerNode {
            node_key: [7u8; 32],
            addresses: vec![IpNet::parse("100.64.0.2/32").unwrap()],
            ..PeerNode::default()
        });
        let (event_tx, _event_rx) =
            mpsc::channel::<EngineEvent>(16);
        engine.inbound_tx = Some(event_tx);
        // 预填满 flow 表（哑 flow，最旧者 src_port=1）。
        let base = Instant::now();
        for i in 0..MAX_UDP_FORWARD_FLOWS {
            let (tx, _rx) = mpsc::channel::<Vec<u8>>(1);
            // 泄漏 rx 保持 flow 存活至测试结束（进程内）。
            std::mem::forget(_rx);
            engine.udp_forward_flows.insert(
                UdpForwardKey {
                    peer_key: [7u8; 32],
                    src: "100.64.0.2".parse().unwrap(),
                    src_port: (i + 1) as u16,
                    dst: "192.0.2.1".parse().unwrap(),
                    dst_port: 53,
                },
                UdpForwardFlow {
                    id: (i + 1) as u64,
                    tx,
                    last_seen: base + Duration::from_millis(i as u64),
                },
            );
        }
        assert_eq!(engine.udp_forward_flows.len(), MAX_UDP_FORWARD_FLOWS);
        // 新 flow 入表：总数仍封顶，最旧被淘汰。
        let packet =
            v4_packet("100.64.0.2", 60000, "192.0.2.53", 53, b"x");
        assert!(engine.try_forward_udp_inbound([7u8; 32], &packet));
        assert_eq!(engine.udp_forward_flows.len(), MAX_UDP_FORWARD_FLOWS);
        assert!(!engine.udp_forward_flows.keys().any(|k| {
            k.src_port == 1 && k.dst_port == 53
        }));
        assert!(engine
            .udp_forward_flows
            .keys()
            .any(|k| k.src_port == 60000));
    }

    fn classify_peer(
        packet: &[u8],
        allow_peer_access: bool,
    ) -> UdpForwardDecision {
        classify_udp_peer_access(
            packet,
            [7u8; 32],
            Some("100.64.0.1".parse().unwrap()),
            Some("fd7a:115c:a1e0::1".parse().unwrap()),
            allow_peer_access,
            &[],
        )
    }

    #[test]
    fn peer_access_classify_forward_and_drops() {
        // 本节点目的转回环同端口，key.dst 保留 tailnet IP
        // 供回复合成（peer 看到源为本节点 tailnet IP）。
        let packet =
            v4_packet("100.64.0.2", 53000, "100.64.0.1", 53, b"query");
        match classify_peer(&packet, true) {
            UdpForwardDecision::Forward {
                key,
                target,
                payload,
            } => {
                assert_eq!(target, "127.0.0.1:53".parse().unwrap());
                assert_eq!(
                    key.dst,
                    "100.64.0.1".parse::<IpAddr>().unwrap()
                );
                assert_eq!(key.dst_port, 53);
                assert_eq!(payload, b"query");
            }
            _ => panic!("应为 Forward"),
        }
        // v6 本节点目的转 [::1] 同端口。
        let packet = build_udp_ip_packet(
            "fd7a:115c:a1e0::2".parse().unwrap(),
            53000,
            "fd7a:115c:a1e0::1".parse().unwrap(),
            123,
            b"v6query",
        );
        match classify_peer(&packet, true) {
            UdpForwardDecision::Forward { target, .. } => {
                assert_eq!(target, "[::1]:123".parse().unwrap());
            }
            _ => panic!("v6 应为 Forward"),
        }
        // 未开启 allow-peer-access：交回（栈丢弃）。
        let packet =
            v4_packet("100.64.0.2", 53000, "100.64.0.1", 53, b"x");
        assert!(matches!(
            classify_peer(&packet, false),
            UdpForwardDecision::NotConsumed
        ));
        // 非本节点目的交 exit 分类。
        let packet =
            v4_packet("100.64.0.2", 53000, "8.8.8.8", 53, b"x");
        assert!(matches!(
            classify_peer(&packet, true),
            UdpForwardDecision::NotConsumed
        ));
        // 回环/广播/组播/未指定目的丢弃（不绕过开关摸本机）。
        for dst in ["127.0.0.1", "255.255.255.255", "224.0.0.1", "0.0.0.0"]
        {
            let packet = v4_packet("100.64.0.2", 53000, dst, 53, b"x");
            assert!(
                matches!(
                    classify_peer(&packet, true),
                    UdpForwardDecision::Dropped
                ),
                "dst {dst} 应丢弃"
            );
        }
        for dst in ["::1", "ff02::1", "::"] {
            let packet = build_udp_ip_packet(
                "fd7a:115c:a1e0::2".parse().unwrap(),
                53000,
                dst.parse().unwrap(),
                53,
                b"x",
            );
            assert!(
                matches!(
                    classify_peer(&packet, true),
                    UdpForwardDecision::Dropped
                ),
                "dst {dst} 应丢弃"
            );
        }
        // 伪造源丢弃：回环/广播/组播/未指定/冒充本节点。
        for src in [
            "127.0.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "0.0.0.0",
            "100.64.0.1",
        ] {
            let packet = v4_packet(src, 53000, "100.64.0.1", 53, b"x");
            assert!(
                matches!(
                    classify_peer(&packet, true),
                    UdpForwardDecision::Dropped
                ),
                "src {src} 应丢弃"
            );
        }
        // 超限 payload / 分片 / checksum 损坏（目的本节点）丢弃。
        let big = vec![0u8; MAX_UDP_FORWARD_PAYLOAD + 1];
        let packet =
            v4_packet("100.64.0.2", 53000, "100.64.0.1", 53, &big);
        assert!(matches!(
            classify_peer(&packet, true),
            UdpForwardDecision::Dropped
        ));
        let mut packet =
            v4_packet("100.64.0.2", 53000, "100.64.0.1", 53, b"x");
        packet[6] |= 0x20; // MF
        assert!(matches!(
            classify_peer(&packet, true),
            UdpForwardDecision::Dropped
        ));
        let mut packet =
            v4_packet("100.64.0.2", 53000, "100.64.0.1", 53, b"x");
        let last = packet.len() - 1;
        packet[last] ^= 0xff;
        assert!(matches!(
            classify_peer(&packet, true),
            UdpForwardDecision::Dropped
        ));
        // TCP 包交栈（入站 TCP 监听路径不受影响）。
        let mut packet =
            v4_packet("100.64.0.2", 53000, "100.64.0.1", 80, b"x");
        packet[9] = 6;
        assert!(matches!(
            classify_peer(&packet, true),
            UdpForwardDecision::NotConsumed
        ));
    }

    fn peer_engine(
        allow_peer_access: bool,
    ) -> (TsEngine, mpsc::Receiver<EngineEvent>) {
        let mut cfg = NodeConfig::default();
        cfg.auth_key = "test-key".into();
        cfg.accept_dns = true;
        cfg.allow_peer_access = allow_peer_access;
        let sink: EventSink = Arc::new(|_, _| {});
        let mut engine = TsEngine::new(cfg, sink).unwrap();
        engine.netmap.self_node = Some(PeerNode {
            addresses: vec![
                IpNet::parse("100.64.0.1/32").unwrap(),
                IpNet::parse("fd7a:115c:a1e0::1/128").unwrap(),
            ],
            ..PeerNode::default()
        });
        // 入站源归属校验：peer [7;32] 拥有 100.64.0.2。
        engine.netmap.peers.push(PeerNode {
            node_key: [7u8; 32],
            addresses: vec![
                IpNet::parse("100.64.0.2/32").unwrap(),
                IpNet::parse("fd7a:115c:a1e0::2/128").unwrap(),
            ],
            ..PeerNode::default()
        });
        let (event_tx, event_rx) = mpsc::channel::<EngineEvent>(16);
        engine.inbound_tx = Some(event_tx);
        (engine, event_rx)
    }

    #[test]
    fn peer_access_disabled_not_consumed() {
        let (mut engine, _event_rx) = peer_engine(false);
        let packet =
            v4_packet("100.64.0.2", 53000, "100.64.0.1", 53, b"x");
        assert!(!engine.try_forward_udp_inbound([7u8; 32], &packet));
        assert!(engine.udp_forward_flows.is_empty());
    }

    #[tokio::test]
    async fn peer_access_engine_loopback_echo() {
        // 环境预检：UDP loopback 不可用（沙箱限制）时跳过。
        if let Ok(probe) =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await
        {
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
                eprintln!("UDP loopback 不可用，跳过 peer echo 测试");
                return;
            }
        }
        // 本机 UDP echo 服务（回环同端口交付目标）。
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, from)) = echo.recv_from(&mut buf).await
                else {
                    break;
                };
                // 本机服务看到的源应为回环临时端口。
                assert!(from.ip().is_loopback());
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });
        let (mut engine, mut event_rx) = peer_engine(true);
        // 同一 4 元组连发两包：复用同一 flow、两次回复
        // 源均为本节点 tailnet IP:同端口。
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            let packet = v4_packet(
                "100.64.0.2",
                53000,
                "100.64.0.1",
                echo_port,
                payload,
            );
            assert!(engine.try_forward_udp_inbound([7u8; 32], &packet));
            assert_eq!(engine.udp_forward_flows.len(), 1);
            let event = tokio::time::timeout(
                Duration::from_secs(2),
                event_rx.recv(),
            )
            .await
            .expect("回复超时")
            .expect("事件通道关闭");
            match event {
                EngineEvent::UdpForwardReply { packet, .. } => {
                    match parse_udp_packet(&packet) {
                        UdpParse::Parsed(parsed) => {
                            assert_eq!(
                                parsed.src,
                                "100.64.0.1".parse::<IpAddr>().unwrap()
                            );
                            assert_eq!(parsed.src_port, echo_port);
                            assert_eq!(
                                parsed.dst,
                                "100.64.0.2".parse::<IpAddr>().unwrap()
                            );
                            assert_eq!(parsed.dst_port, 53000);
                            assert_eq!(parsed.payload, payload);
                        }
                        _ => panic!("回复包应可解析"),
                    }
                }
                _ => panic!("应为 UdpForwardReply"),
            }
        }
    }

    #[tokio::test]
    async fn peer_access_does_not_steal_outbound_reply() {
        let (mut engine, _event_rx) = peer_engine(true);
        // 栈内出站 UDP 会话：dst 100.64.0.2:53，本地端口
        // 首个分配为 49152。
        let mut stack = WgStack::new(
            Some("100.64.0.1".parse().unwrap()),
            None,
            1280,
        );
        stack
            .open_udp(7, "100.64.0.2".parse().unwrap(), 53)
            .unwrap();
        engine.stack = Some(stack);
        // 回包元组对应出站会话：交栈，不建 flow。
        let packet =
            v4_packet("100.64.0.2", 53, "100.64.0.1", 49152, b"answer");
        assert!(!engine.try_forward_udp_inbound([7u8; 32], &packet));
        assert!(engine.udp_forward_flows.is_empty());
        // 同目的端口但源端口不同：peer 主动入站，正常交付。
        let packet =
            v4_packet("100.64.0.2", 9999, "100.64.0.1", 49152, b"hello");
        assert!(engine.try_forward_udp_inbound([7u8; 32], &packet));
        assert_eq!(engine.udp_forward_flows.len(), 1);
    }
    #[test]
    fn ip_version_validate_filter_sort_and_qtype() {
        let mut cfg = NodeConfig::default();
        cfg.auth_key = "test-key".into();
        cfg.accept_dns = true;
        for ok in ["", "prefer-ipv4", "prefer-ipv6", "v4-only",
                   "v6-only", "ipv4-only", "ipv6-only", " V6-ONLY "] {
            cfg.ip_version = ok.into();
            assert!(validate_config(&cfg).is_ok(), "{ok}");
        }
        cfg.ip_version = "ipv5-only".into();
        assert!(validate_config(&cfg)
            .unwrap_err()
            .contains("ip-version"));
        // filter_sort 共用口径（MagicDNS/本地解析/TCP）。
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let both = vec![v6, v4];
        assert_eq!(
            crate::tls_client::filter_sort_ips(
                both.clone(), "v4-only", Some(true)),
            vec![v4]
        );
        assert_eq!(
            crate::tls_client::filter_sort_ips(
                both.clone(), "v6-only", Some(false)),
            vec![v6]
        );
        assert_eq!(
            crate::tls_client::filter_sort_ips(
                both.clone(), "prefer-ipv4", Some(true)),
            vec![v4, v6]
        );
        assert_eq!(
            crate::tls_client::filter_sort_ips(
                both.clone(), "", Some(true)),
            vec![v6, v4]
        );
        assert!(ip_version_allows(v4, "prefer-ipv6"));
        assert!(!ip_version_allows(v6, "v4-only"));
        // 隧道 DNS qtype 按 ip-version。
        assert_eq!(dns_qtype_for("v4-only", true, true, true), 1);
        assert_eq!(dns_qtype_for("v6-only", false, true, true), 28);
        assert_eq!(dns_qtype_for("prefer-ipv6", false, true, true), 28);
        assert_eq!(dns_qtype_for("prefer-ipv6", false, true, false), 1);
        assert_eq!(dns_qtype_for("prefer-ipv4", true, true, true), 1);
        assert_eq!(dns_qtype_for("prefer-ipv4", true, false, true), 28);
        assert_eq!(dns_qtype_for("", true, true, true), 28);
        assert_eq!(dns_qtype_for("", false, true, true), 1);
    }

    #[test]
    fn inbound_udp_source_ownership() {
        // peer 自身地址归属；他人 tailnet 地址不归属。
        let (mut engine, _rx) = peer_engine(true);
        let packet =
            v4_packet("100.64.0.99", 53000, "100.64.0.1", 53, b"x");
        assert!(engine.try_forward_udp_inbound([7u8; 32], &packet));
        assert!(
            engine.udp_forward_flows.is_empty(),
            "伪造源不得建 flow"
        );
        // 未知 peer 同样丢弃。
        let packet =
            v4_packet("100.64.0.2", 53000, "100.64.0.1", 53, b"x");
        assert!(engine.try_forward_udp_inbound([9u8; 32], &packet));
        assert!(engine.udp_forward_flows.is_empty());
        // peer_owns_source：子网路由非默认 allowed 归属，
        // 默认路由不算归属。
        let mut netmap = Netmap::default();
        netmap.peers.push(PeerNode {
            node_key: [7u8; 32],
            addresses: vec![IpNet::parse("100.64.0.2/32").unwrap()],
            allowed_ips: vec![
                IpNet::parse("0.0.0.0/0").unwrap(),
                IpNet::parse("192.168.9.0/24").unwrap(),
            ],
            ..PeerNode::default()
        });
        assert!(peer_owns_source(
            &netmap, [7u8; 32], "100.64.0.2".parse().unwrap()));
        assert!(peer_owns_source(
            &netmap, [7u8; 32], "192.168.9.5".parse().unwrap()));
        assert!(!peer_owns_source(
            &netmap, [7u8; 32], "8.8.8.8".parse().unwrap()));
        assert!(!peer_owns_source(
            &netmap, [7u8; 32], "100.64.0.3".parse().unwrap()));
    }

    #[test]
    fn ponte_peer_selection_and_sgponte_magic() {
        let mut netmap = Netmap::default();
        netmap.peers.push(PeerNode {
            stable_id: "stable-home".into(),
            name: "homemac.tail1234.ts.net".into(),
            node_key: [7u8; 32],
            addresses: vec![IpNet::parse("100.64.0.2/32").unwrap()],
            allowed_ips: vec![
                IpNet::parse("192.168.30.0/24").unwrap(),
            ],
            ..PeerNode::default()
        });
        netmap.peers.push(PeerNode {
            name: "homemac.other.ts.net".into(),
            node_key: [8u8; 32],
            addresses: vec![IpNet::parse("100.64.0.3/32").unwrap()],
            ..PeerNode::default()
        });
        // 短名歧义不选；全名/IP/StableID 唯一匹配。
        assert_eq!(find_ponte_peer(&netmap, "homemac"), None);
        assert_eq!(
            find_ponte_peer(&netmap, "homemac.tail1234.ts.net"),
            Some([7u8; 32]));
        assert_eq!(
            find_ponte_peer(&netmap, "100.64.0.2"),
            Some([7u8; 32]));
        assert_eq!(
            find_ponte_peer(&netmap, "stable-home"),
            Some([7u8; 32]));
        assert_eq!(find_ponte_peer(&netmap, "nope"), None);
        // .sgponte 剥后缀按短名 MagicDNS 解析；未知设备
        // is_magic_name 为真（明确报错不落本地 DNS）。
        netmap.peers.remove(1);
        assert_eq!(
            netmap.resolve_magic("homemac.sgponte", false),
            Some("100.64.0.2".parse().unwrap()));
        assert!(netmap.is_magic_name("ghost.sgponte"));
    }

    #[test]
    fn ts_tick_delay_adapts_to_activity() {
        // 有活动保持原 50ms 高频，与栈定时器无关。
        assert_eq!(
            next_ts_tick_delay(true, None),
            Duration::from_millis(50));
        assert_eq!(
            next_ts_tick_delay(
                true, Some(Duration::from_secs(5))),
            Duration::from_millis(50));
        // 空闲无定时器退避到 1s。
        assert_eq!(
            next_ts_tick_delay(false, None),
            Duration::from_secs(1));
        // 空闲按栈定时器等待，钳制 [50ms, 1s]。
        assert_eq!(
            next_ts_tick_delay(
                false, Some(Duration::from_millis(200))),
            Duration::from_millis(200));
        assert_eq!(
            next_ts_tick_delay(
                false, Some(Duration::from_millis(5))),
            Duration::from_millis(50));
        assert_eq!(
            next_ts_tick_delay(
                false, Some(Duration::from_secs(30))),
            Duration::from_secs(1));
    }

    #[test]
    fn idle_timeout_decision() {
        // 0 = 不回收（常驻）。
        assert!(!idle_timed_out(0, Duration::from_secs(9999), false));
        // 未达超时不回收，达到回收。
        assert!(!idle_timed_out(60, Duration::from_secs(59), false));
        assert!(idle_timed_out(60, Duration::from_secs(60), false));
        // 有在途连接/命令不回收。
        assert!(!idle_timed_out(60, Duration::from_secs(3600), true));
    }

    #[test]
    fn map_frame_and_netmap_caps() {
        // 超上限帧头即拒绝，不等整帧到齐占内存。
        let mut decoder = MapFrameDecoder::new();
        let header = ((MAX_MAP_FRAME_BYTES + 1) as u32)
            .to_le_bytes();
        assert!(decoder.push(&header).is_err());
        // peers 超限截断到上限。
        let key = "a".repeat(64);
        let peers: Vec<Value> = (0..MAX_NETMAP_PEERS + 5)
            .map(|i| {
                json!({"ID": i, "Key": key,
                       "Endpoints": vec!["1.2.3.4:1"; 100]})
            })
            .collect();
        let mut netmap = Netmap::default();
        netmap.apply_map_response(&json!({"Peers": peers}));
        assert_eq!(netmap.peers.len(), MAX_NETMAP_PEERS);
        assert_eq!(
            netmap.peers[0].endpoints.len(),
            MAX_PEER_FIELD_ITEMS);
    }
}
