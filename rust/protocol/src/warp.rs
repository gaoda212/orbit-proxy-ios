//! Cloudflare WARP MASQUE CONNECT-IP（cf-connect-ip）客户端。
//!
//! 与通用 MASQUE（masque.rs 的 classic CONNECT / CONNECT-UDP）
//! 是同一 masque 节点类型的 mode=warp 分支，线格式完全不同：
//! - QUIC/HTTP3，SNI 缺省 consumer-masque.cloudflareclient.com，
//!   扩展 CONNECT：:method=CONNECT、:protocol=cf-connect-ip、
//!   :scheme=https、:authority=cloudflareaccess.com、:path=/。
//!   h3 crate 的 Protocol 只支持 connect-udp/webtransport，
//!   故与 classic CONNECT 一样手写 H3 帧 + 最小 QPACK
//!   （masque.rs 的 RawH3Recv / qpack_encode_headers）。
//! - mTLS：客户端证书由设备 ECDSA P-256 私钥自签生成
//!   （手写最小 DER X.509，CN=warp，见 build_self_signed_cert），
//!   CertificateVerify 由 rustls/ring 以同一私钥签名。
//! - 服务端校验不走 WebPKI 链：叶子证书 SPKI 与配置
//!   endpoint-public-key（base64 SPKI DER）pin 比对，
//!   CertificateVerify 签名仍用 ring 验（WarpPinVerifier）。
//!   pin 即身份，证书有效期/名称不参与校验。
//! - IP 包走 QUIC DATAGRAM：quarter stream id + context ID 0
//!   + IP 包（RFC 9484 CONNECT-IP / RFC 9297）。capsule 流
//!   （CONNECT 流 DATA 帧）排空处理：ADDRESS_ASSIGN /
//!   ROUTE_ADVERTISEMENT 等控制 capsule 记录计数后忽略，
//!   地址以配置 self-ip/self-ip-v6 为准；DATAGRAM capsule
//!   作为回程兜底同样喂入 IP 栈。
//! - 内层 TCP/UDP 复用 wireguard::WgStack（smoltcp 客户端栈），
//!   命令面复用 WgCmd，Manager 侧 GenericUdpSender::Wireguard
//!   变体与 streams 转发与 WireGuard 共用。
//!
//! 引擎模型：每节点一条共享 QUIC 连接，懒连接（首个
//! TCP/UDP/Probe 需求触发拨号，等待者排队），连接失败把
//! 原因 Event::Error 上报全部等待连接；断线后现有连接
//! 全部失败上报，下次需求重新拨号；空闲无连接 120 秒
//! 主动关闭省电（连接存活期 QUIC keepalive 20 秒）。
//!
//! 边界（如实标注）：
//! - 本地沙箱 UDP 出站被禁，未与真实 Cloudflare WARP
//!   endpoint 实测连通；线格式按 cf-connect-ip 公开实现
//!   （usque 等）与 RFC 9484/9297/9220 构造，本地以内存
//!   UDP 假服务端回环测试覆盖引擎/mTLS/编解码。
//! - TCP/UDP 目标域名用 dns_cache::lookup 本地解析
//!   （规则层通常已解析为 IP 才进引擎；域名直达时解析
//!   在本地发生，不经 WARP 隧道内 DNS）。
//! - 隧道 MTU 缺省 1280；QUIC initial_mtu 按 MTU+100
//!   估计（路径 MTU 不足时 quinn 黑洞检测会下调，
//!   期间大包 datagram 丢弃计数、TCP 靠重传恢复）。

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::config::NodeConfig;
use crate::masque::{decode_varint, encode_varint, RawH3Recv};
use crate::quic_client::{Event, EventSink, SocketFactory};
use crate::tls_client::IO_TIMEOUT;
use crate::wireguard::{StackEvent, WgCmd, WgStack};

pub const DEFAULT_SNI: &str = "consumer-masque.cloudflareclient.com";
const AUTHORITY: &str = "cloudflareaccess.com";
const PROTOCOL: &str = "cf-connect-ip";
/// 空闲无连接多久关闭 QUIC 连接省电（下次需求重连）。
const IDLE_CLOSE: Duration = Duration::from_secs(120);
/// 隧道未建立时排队的内层 IP 包上限（包数/字节）：
/// 128KiB 约 100 个 MTU 包，建连窗口内足够，超限
/// 丢弃由内层 TCP 重传/UDP 语义兜底。
const MAX_QUEUED_PACKETS: usize = 128;
const MAX_QUEUED_BYTES: usize = 128 * 1024;
/// capsule 增量解析缓冲上限（控制 capsule 很小，
/// DATAGRAM capsule 至多一个 IP 包；64KiB 对
/// ADDRESS_ASSIGN/ROUTE_ADVERTISEMENT 亦留足余量）。
const MAX_CAPSULE_BUFFER: usize = 128 * 1024;
const MAX_CAPSULE_LEN: u64 = 64 * 1024;
/// 引擎内部事件通道容量（datagram/capsule/拨号结果）：
/// 满时读任务阻塞、QUIC 接收缓冲封顶后丢弃，内存有界。
/// 128 个事件约 170KiB 在途数据报。
const INTERNAL_QUEUE: usize = 128;

pub fn effective_port(cfg: &NodeConfig) -> u16 {
    if cfg.port == 0 {
        443
    } else {
        cfg.port
    }
}

pub fn effective_mtu(cfg: &NodeConfig) -> usize {
    if cfg.mtu == 0 {
        1280
    } else {
        cfg.mtu as usize
    }
}

fn effective_sni(cfg: &NodeConfig) -> &str {
    let sni = cfg.sni.trim();
    if sni.is_empty() {
        DEFAULT_SNI
    } else {
        sni
    }
}

/// self-ip/self-ip-v6 解析：容忍注册资料常见的
/// /32、/128 后缀（其余前缀长度拒绝，避免误填网段）。
fn parse_self_ip_v4(raw: &str) -> Option<Ipv4Addr> {
    let (addr, prefix) = match raw.trim().split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (raw.trim(), None),
    };
    if let Some(prefix) = prefix {
        if prefix != "32" {
            return None;
        }
    }
    addr.parse().ok()
}

fn parse_self_ip_v6(raw: &str) -> Option<Ipv6Addr> {
    let (addr, prefix) = match raw.trim().split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (raw.trim(), None),
    };
    if let Some(prefix) = prefix {
        if prefix != "128" {
            return None;
        }
    }
    addr.parse().ok()
}


/// 密钥材料校验缓存：NodeConfig::parse 在每条连接都
/// validate，WARP 私钥/endpoint 公钥的 DER 解析与
/// P-256 点校验是其中最贵的一步。同材料成功结果按
/// SHA-256 哈希缓存（私钥不落明文键），上限 8 条、
/// 满时整体清空；失败不缓存，改对配置立即生效。
fn validate_key_material(cfg: &NodeConfig) -> Result<(), String> {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(cfg.private_key.as_bytes());
    hasher.update([0u8]);
    hasher.update(cfg.endpoint_pub_key.as_bytes());
    let key: [u8; 32] = hasher.finalize().into();
    fn cache() -> &'static std::sync::Mutex<
        std::collections::HashSet<[u8; 32]>,
    > {
        static CACHE: std::sync::OnceLock<
            std::sync::Mutex<std::collections::HashSet<[u8; 32]>>,
        > = std::sync::OnceLock::new();
        CACHE.get_or_init(|| std::sync::Mutex::new(Default::default()))
    }
    if cache().lock().unwrap().contains(&key) {
        return Ok(());
    }
    parse_private_key(&cfg.private_key)?;
    parse_endpoint_pub_key(&cfg.endpoint_pub_key)?;
    let mut guard = cache().lock().unwrap();
    if guard.len() >= 8 {
        guard.clear();
    }
    guard.insert(key);
    Ok(())
}

pub fn validate_config(cfg: &NodeConfig) -> Result<(), String> {
    if cfg.private_key.trim().is_empty() {
        return Err(
            "WARP 节点缺少 private-key（设备私钥：base64 的 SEC1/PKCS8 DER 或 PEM）"
                .into(),
        );
    }
    if cfg.endpoint_pub_key.trim().is_empty() {
        return Err(
            "WARP 节点缺少 endpoint-public-key（endpoint 公钥：base64 的 SPKI DER）"
                .into(),
        );
    }
    validate_key_material(cfg)?;
    if cfg.self_ip.trim().is_empty() && cfg.self_ip_v6.trim().is_empty() {
        return Err(
            "WARP 节点缺少 self-ip/self-ip-v6（注册分配的隧道地址，至少填一个）"
                .into(),
        );
    }
    if !cfg.self_ip.trim().is_empty() {
        match parse_self_ip_v4(&cfg.self_ip) {
            Some(ip) if !ip.is_unspecified() && !ip.is_loopback() => {}
            _ => {
                return Err(format!(
                    "WARP self-ip 无效：{}（应为注册分配的 IPv4 地址）",
                    cfg.self_ip.trim()
                ))
            }
        }
    }
    if !cfg.self_ip_v6.trim().is_empty() {
        match parse_self_ip_v6(&cfg.self_ip_v6) {
            Some(ip) if !ip.is_unspecified() && !ip.is_loopback() => {}
            _ => {
                return Err(format!(
                    "WARP self-ip-v6 无效：{}（应为注册分配的 IPv6 地址）",
                    cfg.self_ip_v6.trim()
                ))
            }
        }
    }
    if cfg.mtu != 0 && !(576..=1420).contains(&cfg.mtu) {
        return Err(format!(
            "WARP mtu={} 超出 576-1420（缺省 1280）",
            cfg.mtu
        ));
    }
    if cfg.sni_is_off() {
        return Err(
            "WARP 不支持 sni=off（SNI 用于选站，缺省 consumer-masque.cloudflareclient.com）"
                .into(),
        );
    }
    if !cfg.username.is_empty() || !cfg.password.is_empty() {
        return Err(
            "WARP 模式不用 username/password（认证靠设备私钥 mTLS），请去掉"
                .into(),
        );
    }
    if !cfg.port_hopping.is_empty() {
        return Err(
            "WARP 模式不支持 port-hopping，请去掉（endpoint 端口固定）"
                .into(),
        );
    }
    if cfg.skip_cert_verify || !cfg.pin_sha256.is_empty() {
        return Err(
            "WARP 服务端校验靠 endpoint-public-key pin，不用 skip-server-cert-verify/server-cert-fingerprint-sha256，请去掉"
                .into(),
        );
    }
    if !cfg.alpn.is_empty()
        && !(cfg.alpn.len() == 1 && cfg.alpn[0].eq_ignore_ascii_case("h3"))
    {
        return Err("WARP ALPN 固定 h3，请去掉 alpn 参数".into());
    }
    Ok(())
}

// MARK: - 最小 DER 编解码（私钥/证书/SPKI）

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

/// DER INTEGER（非负，大端字节串，自动补符号位 0）。
fn der_integer(data: &[u8]) -> Vec<u8> {
    let mut body: Vec<u8> = data
        .iter()
        .skip_while(|b| **b == 0)
        .copied()
        .collect();
    if body.is_empty() {
        body.push(0);
    }
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    der_tlv(0x02, &body)
}

fn der_oid(content: &[u8]) -> Vec<u8> {
    der_tlv(0x06, content)
}

/// OID 内容字节：id-ecPublicKey 1.2.840.10045.2.1。
const OID_EC_PUBLIC_KEY: &[u8] =
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// OID 内容字节：prime256v1 1.2.840.10045.3.1.7。
const OID_PRIME256V1: &[u8] =
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// OID 内容字节：ecdsa-with-SHA256 1.2.840.10045.4.3.2。
const OID_ECDSA_SHA256: &[u8] =
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

struct DerReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.offset
    }

    fn is_empty(&self) -> bool {
        self.offset >= self.data.len()
    }

    /// 读一个 TLV，返回 (tag, content, 完整 TLV 切片)。
    fn read_tlv(&mut self) -> Option<(u8, &'a [u8], &'a [u8])> {
        let start = self.offset;
        let tag = *self.data.get(self.offset)?;
        self.offset += 1;
        // 只处理单字节 tag（本文件涉及的结构均为单字节）。
        if tag & 0x1F == 0x1F {
            return None;
        }
        let first_len = *self.data.get(self.offset)?;
        self.offset += 1;
        let len = if first_len < 0x80 {
            first_len as usize
        } else {
            let n = (first_len & 0x7F) as usize;
            if n == 0 || n > 4 || self.remaining() < n {
                return None;
            }
            let mut value = 0usize;
            for i in 0..n {
                value = (value << 8)
                    | self.data[self.offset + i] as usize;
            }
            self.offset += n;
            value
        };
        if self.remaining() < len {
            return None;
        }
        let content = &self.data[self.offset..self.offset + len];
        self.offset += len;
        Some((tag, content, &self.data[start..self.offset]))
    }

    /// 读期望 tag 的 TLV 内容。
    fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (actual, content, _) = self.read_tlv()?;
        if actual != tag {
            return None;
        }
        Some(content)
    }
}

// MARK: - P-256 域运算（仅私钥缺公钥时推导公钥 + 点校验）
//
// ring 的 EcdsaKeyPair::from_pkcs8 要求 PKCS8 内含公钥且
// 校验公私钥一致性；SEC1/PKCS8 若缺公钥部分（部分工具
// 导出形态），需由标量推导公钥点。Jacobian 坐标标量乘，
// 域乘用 double-and-add（常数时间无关：输入是本机私钥，
// 但运算次数只依赖公开的曲线参数与标量位数，分支依赖
// 标量比特——与 ssh.rs big_mod 同为本机私钥路径的取舍，
// 推导结果随即被 ring 一致性校验兜底）。

/// 域元素：小端 4×u64，值 < p。
type Fe = [u64; 4];

const P256_P: Fe = [
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];
const P256_B: Fe = [
    0x3BCE_3C3E_27D2_604B,
    0x651D_06B0_CC53_B0F6,
    0xB3EB_BD55_7698_86BC,
    0x5AC6_35D8_AA3A_93E7,
];
const P256_GX: Fe = [
    0xF4A1_3945_D898_C296,
    0x7703_7D81_2DEB_33A0,
    0xF8BC_E6E5_63A4_40F2,
    0x6B17_D1F2_E12C_4247,
];
const P256_GY: Fe = [
    0xCBB6_4068_37BF_51F5,
    0x2BCE_3357_6B31_5ECE,
    0x8EE7_EB4A_7C0F_9E16,
    0x4FE3_42E2_FE1A_7F9B,
];
/// 曲线阶 n（大端字节，标量范围校验用）。
const P256_N_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD,
    0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
    0x25, 0x51,
];

fn fe_from_be(bytes: &[u8; 32]) -> Fe {
    let mut fe = [0u64; 4];
    for i in 0..4 {
        let mut limb = [0u8; 8];
        limb.copy_from_slice(&bytes[(3 - i) * 8..(3 - i) * 8 + 8]);
        fe[i] = u64::from_be_bytes(limb);
    }
    fe
}

fn fe_to_be(fe: &Fe) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[(3 - i) * 8..(3 - i) * 8 + 8]
            .copy_from_slice(&fe[i].to_be_bytes());
    }
    out
}

fn fe_cmp(a: &Fe, b: &Fe) -> std::cmp::Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

fn fe_is_zero(a: &Fe) -> bool {
    a.iter().all(|limb| *limb == 0)
}

/// a + b mod p（a,b < p）。
fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = a[i] as u128 + b[i] as u128 + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    if carry != 0 || fe_cmp(&out, &P256_P) != std::cmp::Ordering::Less
    {
        // out -= p（carry 时真值 out+2^256，减 p 后仍正确：
        // 借位自然回绕到正确结果）。
        let mut borrow = 0i128;
        for i in 0..4 {
            let diff = out[i] as i128 - P256_P[i] as i128 - borrow;
            out[i] = diff as u64;
            borrow = if diff < 0 { 1 } else { 0 };
        }
    }
    out
}

/// a - b mod p（a,b < p）。
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let diff = a[i] as i128 - b[i] as i128 - borrow;
        out[i] = diff as u64;
        borrow = if diff < 0 { 1 } else { 0 };
    }
    if borrow != 0 {
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = out[i] as u128 + P256_P[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
    }
    out
}

/// a * b mod p（double-and-add，256 轮）。
fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut result = [0u64; 4];
    for bit in (0..256).rev() {
        result = fe_add(&result, &result);
        if (b[bit / 64] >> (bit % 64)) & 1 == 1 {
            result = fe_add(&result, a);
        }
    }
    result
}

fn fe_inv(a: &Fe) -> Fe {
    // Fermat：a^(p-2)。p-2 大端：
    // FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFD
    let exp: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFD,
    ];
    let mut result = [1u64, 0, 0, 0];
    for byte in exp {
        for shift in (0..8).rev() {
            result = fe_mul(&result, &result);
            if (byte >> shift) & 1 == 1 {
                result = fe_mul(&result, a);
            }
        }
    }
    result
}

/// Jacobian 点 (X, Y, Z)，Z=0 为无穷远。
#[derive(Clone, Copy)]
struct JacPoint {
    x: Fe,
    y: Fe,
    z: Fe,
}

fn jac_double(p: &JacPoint) -> JacPoint {
    if fe_is_zero(&p.z) || fe_is_zero(&p.y) {
        return JacPoint {
            x: [0; 4],
            y: [1, 0, 0, 0],
            z: [0; 4],
        };
    }
    // a=-3 优化公式（EFD dbl-2001-b）。
    let delta = fe_mul(&p.z, &p.z);
    let gamma = fe_mul(&p.y, &p.y);
    let beta = fe_mul(&p.x, &gamma);
    let alpha = {
        let t = fe_mul(&fe_sub(&p.x, &delta), &fe_add(&p.x, &delta));
        fe_add(&fe_add(&t, &t), &t)
    };
    let beta4 = {
        let b2 = fe_add(&beta, &beta);
        fe_add(&b2, &b2)
    };
    let beta8 = fe_add(&beta4, &beta4);
    let x3 = fe_sub(&fe_mul(&alpha, &alpha), &beta8);
    let z3 = fe_sub(
        &fe_sub(&fe_mul(&fe_add(&p.y, &p.z), &fe_add(&p.y, &p.z)), &gamma),
        &delta,
    );
    let gamma2 = fe_mul(&gamma, &gamma);
    let gamma2_8 = {
        let g2 = fe_add(&gamma2, &gamma2);
        let g4 = fe_add(&g2, &g2);
        fe_add(&g4, &g4)
    };
    let y3 = fe_sub(
        &fe_mul(&alpha, &fe_sub(&beta4, &x3)),
        &gamma2_8,
    );
    JacPoint { x: x3, y: y3, z: z3 }
}

fn jac_add(p: &JacPoint, q: &JacPoint) -> JacPoint {
    if fe_is_zero(&p.z) {
        return *q;
    }
    if fe_is_zero(&q.z) {
        return *p;
    }
    // EFD add-2007-bl。
    let z1z1 = fe_mul(&p.z, &p.z);
    let z2z2 = fe_mul(&q.z, &q.z);
    let u1 = fe_mul(&p.x, &z2z2);
    let u2 = fe_mul(&q.x, &z1z1);
    let s1 = fe_mul(&fe_mul(&p.y, &q.z), &z2z2);
    let s2 = fe_mul(&fe_mul(&q.y, &p.z), &z1z1);
    let h = fe_sub(&u2, &u1);
    if fe_is_zero(&h) {
        if fe_cmp(&s1, &s2) == std::cmp::Ordering::Equal {
            return jac_double(p);
        }
        return JacPoint {
            x: [0; 4],
            y: [1, 0, 0, 0],
            z: [0; 4],
        };
    }
    let two_h = fe_add(&h, &h);
    let i = fe_mul(&two_h, &two_h);
    let j = fe_mul(&h, &i);
    let r = {
        let d = fe_sub(&s2, &s1);
        fe_add(&d, &d)
    };
    let v = fe_mul(&u1, &i);
    let v2 = fe_add(&v, &v);
    let x3 = fe_sub(&fe_sub(&fe_mul(&r, &r), &j), &v2);
    let s1j2 = {
        let t = fe_mul(&s1, &j);
        fe_add(&t, &t)
    };
    let y3 = fe_sub(&fe_mul(&r, &fe_sub(&v, &x3)), &s1j2);
    let z3 = fe_mul(
        &fe_sub(
            &fe_sub(
                &fe_mul(&fe_add(&p.z, &q.z), &fe_add(&p.z, &q.z)),
                &z1z1,
            ),
            &z2z2,
        ),
        &h,
    );
    JacPoint { x: x3, y: y3, z: z3 }
}

/// 标量乘基点，返回未压缩公钥点 0x04||X||Y。
fn p256_public_from_scalar(scalar: &[u8; 32]) -> [u8; 65] {
    let mut result = JacPoint {
        x: [0; 4],
        y: [1, 0, 0, 0],
        z: [0; 4],
    };
    let mut addend = JacPoint {
        x: P256_GX,
        y: P256_GY,
        z: [1, 0, 0, 0],
    };
    for bit in 0..256 {
        let byte = scalar[31 - bit / 8];
        if (byte >> (bit % 8)) & 1 == 1 {
            result = jac_add(&result, &addend);
        }
        addend = jac_double(&addend);
    }
    let z_inv = fe_inv(&result.z);
    let z_inv2 = fe_mul(&z_inv, &z_inv);
    let z_inv3 = fe_mul(&z_inv2, &z_inv);
    let x = fe_mul(&result.x, &z_inv2);
    let y = fe_mul(&result.y, &z_inv3);
    let mut point = [0u8; 65];
    point[0] = 0x04;
    point[1..33].copy_from_slice(&fe_to_be(&x));
    point[33..65].copy_from_slice(&fe_to_be(&y));
    point
}

/// 未压缩点在曲线上校验（坐标 < p 且 y²=x³-3x+b）。
fn p256_point_on_curve(point: &[u8]) -> bool {
    if point.len() != 65 || point[0] != 0x04 {
        return false;
    }
    let x_bytes: [u8; 32] = point[1..33].try_into().unwrap();
    let y_bytes: [u8; 32] = point[33..65].try_into().unwrap();
    let x = fe_from_be(&x_bytes);
    let y = fe_from_be(&y_bytes);
    if fe_cmp(&x, &P256_P) != std::cmp::Ordering::Less
        || fe_cmp(&y, &P256_P) != std::cmp::Ordering::Less
    {
        return false;
    }
    let lhs = fe_mul(&y, &y);
    let x3 = fe_mul(&fe_mul(&x, &x), &x);
    let three_x = fe_add(&fe_add(&x, &x), &x);
    let rhs = fe_add(&fe_sub(&x3, &three_x), &P256_B);
    fe_cmp(&lhs, &rhs) == std::cmp::Ordering::Equal
}

// MARK: - 设备私钥解析（SEC1 / PKCS8 / PEM）

/// 解析后的设备密钥：标量 + 未压缩公钥点 + 归一化
/// PKCS8 DER（供 rustls PrivateKeyDer，内含公钥，
/// ring 建钥时校验公私钥一致性）。私钥材料不进日志：
/// 本结构不实现 Debug，错误文案不含密钥内容。
pub struct DeviceKey {
    public_point: [u8; 65],
    pkcs8_der: Vec<u8>,
}

fn key_error(detail: &str) -> String {
    format!(
        "WARP private-key 无效：{detail}（应为 ECDSA P-256 私钥，base64 的 SEC1/PKCS8 DER 或 PEM）"
    )
}

/// 从 PEM 文本或 base64 文本取出 DER 字节。
fn decode_key_material(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.contains("-----BEGIN") {
        let mut base64 = String::new();
        let mut inside = false;
        for line in trimmed.lines() {
            let line = line.trim();
            if line.starts_with("-----BEGIN") {
                inside = true;
                continue;
            }
            if line.starts_with("-----END") {
                break;
            }
            if inside {
                base64.push_str(line);
            }
        }
        if base64.is_empty() {
            return Err(key_error("PEM 内容为空"));
        }
        return crate::snell::base64_decode(&base64)
            .ok_or_else(|| key_error("PEM 内 base64 解码失败"));
    }
    crate::snell::base64_decode(trimmed)
        .ok_or_else(|| key_error("不是合法 base64"))
}

/// 解析 SEC1 ECPrivateKey 内容（RFC 5915）：
/// SEQ { INTEGER 1, OCTET STRING 标量,
///       [0] OID 曲线（可选）, [1] BIT STRING 公钥（可选） }。
fn parse_sec1(der: &[u8]) -> Result<([u8; 32], Option<[u8; 65]>), String> {
    let mut outer = DerReader::new(der);
    let body = outer
        .expect(0x30)
        .ok_or_else(|| key_error("SEC1 结构不是 SEQUENCE"))?;
    if !outer.is_empty() {
        return Err(key_error("SEC1 尾部有多余字节"));
    }
    let mut reader = DerReader::new(body);
    let version = reader
        .expect(0x02)
        .ok_or_else(|| key_error("SEC1 缺版本整数"))?;
    if version != [1] {
        return Err(key_error("SEC1 版本应为 1"));
    }
    let scalar_raw = reader
        .expect(0x04)
        .ok_or_else(|| key_error("SEC1 缺私钥标量"))?;
    let scalar = normalize_scalar(scalar_raw)?;
    let mut public = None;
    while !reader.is_empty() {
        let (tag, content, _) = reader
            .read_tlv()
            .ok_or_else(|| key_error("SEC1 可选字段截断"))?;
        match tag {
            0xA0 => {
                // [0] parameters：曲线 OID 必须为 prime256v1。
                let mut inner = DerReader::new(content);
                let oid = inner
                    .expect(0x06)
                    .ok_or_else(|| key_error("SEC1 曲线参数不是 OID"))?;
                if oid != OID_PRIME256V1 {
                    return Err(key_error("曲线不是 P-256（prime256v1）"));
                }
            }
            0xA1 => {
                let mut inner = DerReader::new(content);
                let bits = inner
                    .expect(0x03)
                    .ok_or_else(|| key_error("SEC1 公钥不是 BIT STRING"))?;
                public = Some(parse_public_point_bits(bits)?);
            }
            _ => return Err(key_error("SEC1 含未知字段")),
        }
    }
    Ok((scalar, public))
}

fn normalize_scalar(raw: &[u8]) -> Result<[u8; 32], String> {
    let mut bytes: &[u8] = raw;
    while bytes.len() > 32 && bytes[0] == 0 {
        bytes = &bytes[1..];
    }
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(key_error("私钥标量长度不对"));
    }
    let mut scalar = [0u8; 32];
    scalar[32 - bytes.len()..].copy_from_slice(bytes);
    if scalar.iter().all(|b| *b == 0)
        || scalar.as_slice() >= P256_N_BE.as_slice()
    {
        return Err(key_error("私钥标量超出 P-256 范围"));
    }
    Ok(scalar)
}

fn parse_public_point_bits(bits: &[u8]) -> Result<[u8; 65], String> {
    if bits.len() != 66 || bits[0] != 0 {
        return Err(key_error("公钥应为未压缩点（65 字节）"));
    }
    let point: [u8; 65] = bits[1..].try_into().unwrap();
    if !p256_point_on_curve(&point) {
        return Err(key_error("公钥点不在 P-256 曲线上"));
    }
    Ok(point)
}

/// 解析 PKCS8 PrivateKeyInfo（RFC 5958）：
/// SEQ { INTEGER 0, AlgorithmIdentifier, OCTET STRING SEC1,
///       [1] BIT STRING 公钥（可选） }。
fn parse_pkcs8(
    der: &[u8],
) -> Result<([u8; 32], Option<[u8; 65]>), String> {
    let mut outer = DerReader::new(der);
    let body = outer
        .expect(0x30)
        .ok_or_else(|| key_error("PKCS8 结构不是 SEQUENCE"))?;
    if !outer.is_empty() {
        return Err(key_error("PKCS8 尾部有多余字节"));
    }
    let mut reader = DerReader::new(body);
    let version = reader
        .expect(0x02)
        .ok_or_else(|| key_error("PKCS8 缺版本整数"))?;
    if version != [0] {
        return Err(key_error("PKCS8 版本应为 0"));
    }
    let alg_body = reader
        .expect(0x30)
        .ok_or_else(|| key_error("PKCS8 缺算法标识"))?;
    let mut alg = DerReader::new(alg_body);
    let alg_oid = alg
        .expect(0x06)
        .ok_or_else(|| key_error("PKCS8 算法标识缺 OID"))?;
    if alg_oid != OID_EC_PUBLIC_KEY {
        return Err(key_error("算法不是 EC 公钥（id-ecPublicKey）"));
    }
    let curve_oid = alg
        .expect(0x06)
        .ok_or_else(|| key_error("PKCS8 缺曲线 OID"))?;
    if curve_oid != OID_PRIME256V1 {
        return Err(key_error("曲线不是 P-256（prime256v1）"));
    }
    let sec1_der = reader
        .expect(0x04)
        .ok_or_else(|| key_error("PKCS8 缺私钥内容"))?;
    let (scalar, mut public) = parse_sec1(sec1_der)?;
    while !reader.is_empty() {
        let (tag, content, _) = reader
            .read_tlv()
            .ok_or_else(|| key_error("PKCS8 可选字段截断"))?;
        if tag == 0xA1 {
            // RFC 5958 [1] publicKey BIT STRING（隐式标签，
            // 内容即 BIT STRING 内容：未用位数 + 点）。
            if public.is_none() {
                public = Some(parse_public_point_bits(content)?);
            }
        }
        // [0] attributes 等其余可选字段忽略。
    }
    Ok((scalar, public))
}

/// 构造归一化 PKCS8 DER（SEC1 内含公钥 [1]），
/// ring from_pkcs8 与 rustls PrivateKeyDer 共用。
fn build_pkcs8(scalar: &[u8; 32], public_point: &[u8; 65]) -> Vec<u8> {
    let mut ec_body = der_integer(&[1]);
    ec_body.extend_from_slice(&der_tlv(0x04, scalar));
    let mut bits = vec![0u8];
    bits.extend_from_slice(public_point);
    ec_body.extend_from_slice(&der_tlv(0xA1, &der_tlv(0x03, &bits)));
    let ec_seq = der_tlv(0x30, &ec_body);
    let mut alg_body = der_oid(OID_EC_PUBLIC_KEY);
    alg_body.extend_from_slice(&der_oid(OID_PRIME256V1));
    let mut body = der_integer(&[0]);
    body.extend_from_slice(&der_tlv(0x30, &alg_body));
    body.extend_from_slice(&der_tlv(0x04, &ec_seq));
    der_tlv(0x30, &body)
}

pub fn parse_private_key(raw: &str) -> Result<DeviceKey, String> {
    let der = decode_key_material(raw)?;
    // SEC1 与 PKCS8 外层同为 SEQUENCE，靠第二字段区分：
    // PKCS8 第二字段是 AlgorithmIdentifier SEQUENCE，
    // SEC1 第二字段是 OCTET STRING 标量。先试 PKCS8，
    // 结构不符再试 SEC1，错误文案取更具体的一边。
    let (scalar, public) = match parse_pkcs8(&der) {
        Ok(parsed) => parsed,
        Err(pkcs8_error) => match parse_sec1(&der) {
            Ok(parsed) => parsed,
            Err(sec1_error) => {
                // 含曲线/范围等具体原因时优先报具体者。
                if sec1_error.contains("P-256")
                    || pkcs8_error.contains("P-256")
                {
                    return Err(if pkcs8_error.contains("P-256") {
                        pkcs8_error
                    } else {
                        sec1_error
                    });
                }
                return Err(key_error("既不是 SEC1 也不是 PKCS8 结构"));
            }
        },
    };
    let public_point = match public {
        Some(point) => point,
        None => p256_public_from_scalar(&scalar),
    };
    let pkcs8_der = build_pkcs8(&scalar, &public_point);
    Ok(DeviceKey {
        public_point,
        pkcs8_der,
    })
}

// MARK: - SPKI（endpoint 公钥 pin）

/// 由未压缩点构造 SPKI DER。
fn build_spki(public_point: &[u8; 65]) -> Vec<u8> {
    let mut alg_body = der_oid(OID_EC_PUBLIC_KEY);
    alg_body.extend_from_slice(&der_oid(OID_PRIME256V1));
    let mut bits = vec![0u8];
    bits.extend_from_slice(public_point);
    let mut body = der_tlv(0x30, &alg_body);
    body.extend_from_slice(&der_tlv(0x03, &bits));
    der_tlv(0x30, &body)
}

/// 解析 SPKI DER 并校验为 P-256 公钥，返回完整 DER
/// （归一化重编码，与证书内 SPKI 逐字节比对）。
fn parse_spki(der: &[u8]) -> Result<Vec<u8>, String> {
    let mut outer = DerReader::new(der);
    let body = outer
        .expect(0x30)
        .ok_or_else(|| "SPKI 结构不是 SEQUENCE".to_string())?;
    if !outer.is_empty() {
        return Err("SPKI 尾部有多余字节".into());
    }
    let mut reader = DerReader::new(body);
    let alg_body = reader
        .expect(0x30)
        .ok_or_else(|| "SPKI 缺算法标识".to_string())?;
    let mut alg = DerReader::new(alg_body);
    if alg.expect(0x06) != Some(OID_EC_PUBLIC_KEY) {
        return Err("SPKI 算法不是 EC 公钥".into());
    }
    if alg.expect(0x06) != Some(OID_PRIME256V1) {
        return Err("SPKI 曲线不是 P-256".into());
    }
    let bits = reader
        .expect(0x03)
        .ok_or_else(|| "SPKI 缺公钥 BIT STRING".to_string())?;
    let point = parse_public_point_bits(bits)
        .map_err(|_| "SPKI 公钥点无效".to_string())?;
    Ok(build_spki(&point))
}

fn parse_endpoint_pub_key(raw: &str) -> Result<Vec<u8>, String> {
    // base64 SPKI DER 为准，兼容 PEM PUBLIC KEY 包裹。
    let der = decode_key_material(raw).map_err(|_| {
        "WARP endpoint-public-key 不是合法 base64".to_string()
    })?;
    parse_spki(&der).map_err(|detail| {
        format!(
            "WARP endpoint-public-key 无效：{detail}（应为 base64 的 SPKI DER，P-256 公钥）"
        )
    })
}

/// 从叶子证书 DER 提取 SPKI 完整 TLV 切片。
/// Certificate ::= SEQ { tbs SEQ { [0] version?, serial,
/// signature, issuer, validity, subject, spki, ... }, ... }
fn extract_spki_from_cert(cert_der: &[u8]) -> Option<&[u8]> {
    let mut outer = DerReader::new(cert_der);
    let cert_body = outer.expect(0x30)?;
    let mut cert = DerReader::new(cert_body);
    let tbs_body = cert.expect(0x30)?;
    let mut tbs = DerReader::new(tbs_body);
    // 可选 [0] EXPLICIT version。
    let mut fields = Vec::new();
    while !tbs.is_empty() {
        let (tag, _content, full) = tbs.read_tlv()?;
        fields.push((tag, full));
        if fields.len() > 16 {
            return None;
        }
    }
    let skip = if fields.first().map(|(tag, _)| *tag) == Some(0xA0) {
        1
    } else {
        0
    };
    // serial, signature, issuer, validity, subject, spki
    let (_, spki) = fields.get(skip + 5)?;
    Some(spki)
}

/// 叶子证书 SPKI 是否与预期 pin 一致（长度 + 逐字节，
/// XOR 折叠避免早退比较）。
fn spki_pin_matches(cert_der: &[u8], expected_spki: &[u8]) -> bool {
    let Some(actual) = extract_spki_from_cert(cert_der) else {
        return false;
    };
    if actual.len() != expected_spki.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..actual.len() {
        diff |= actual[i] ^ expected_spki[i];
    }
    diff == 0
}

// MARK: - 自签客户端证书（手写最小 DER X.509）

/// unix 秒 -> (年, 月, 日, 时, 分, 秒) UTC
/// （Howard Hinnant civil_from_days 算法）。
fn civil_from_unix(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    let (hour, minute, second) = (
        (day_secs / 3600) as u32,
        ((day_secs % 3600) / 60) as u32,
        (day_secs % 60) as u32,
    );
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day, hour, minute, second)
}

/// UTCTime（YYMMDDHHMMSSZ，1950-2049）或
/// GeneralizedTime（YYYYMMDDHHMMSSZ）。
fn der_time(unix_secs: i64) -> Vec<u8> {
    let (year, month, day, hour, minute, second) =
        civil_from_unix(unix_secs);
    if (1950..2050).contains(&year) {
        let text = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        );
        der_tlv(0x17, text.as_bytes())
    } else {
        let text = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year, month, day, hour, minute, second
        );
        der_tlv(0x18, text.as_bytes())
    }
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    // Name ::= RDNSequence { SET { SEQ { OID 2.5.4.3, UTF8String } } }
    let mut atv = der_oid(&[0x55, 0x04, 0x03]);
    atv.extend_from_slice(&der_tlv(0x0C, cn.as_bytes()));
    der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)))
}

/// 设备私钥自签客户端证书：v3，CN=warp，
/// 有效期 [now-1天, now+10年]，basicConstraints CA:FALSE
/// + keyUsage digitalSignature，ecdsa-with-SHA256 签名
/// （ring ASN.1 形态）。服务端按公钥识别设备，
/// 证书其余字段不参与身份判定。
fn build_self_signed_cert(
    key: &DeviceKey,
    now_unix: i64,
) -> Result<Vec<u8>, String> {
    let alg_id = der_tlv(0x30, &der_oid(OID_ECDSA_SHA256));
    let mut tbs = Vec::new();
    // [0] EXPLICIT version v3 (2)
    tbs.extend_from_slice(&der_tlv(0xA0, &der_integer(&[2])));
    // serial：随机 8 字节（最高位清零保正、非零）
    let mut serial = crate::random_bytes(8);
    serial[0] &= 0x7F;
    if serial.iter().all(|b| *b == 0) {
        serial[7] = 1;
    }
    tbs.extend_from_slice(&der_integer(&serial));
    tbs.extend_from_slice(&alg_id);
    tbs.extend_from_slice(&der_name_cn("warp")); // issuer
    let mut validity = der_time(now_unix - 86_400);
    validity.extend_from_slice(&der_time(
        now_unix + 10 * 365 * 86_400 + 2 * 86_400,
    ));
    tbs.extend_from_slice(&der_tlv(0x30, &validity));
    tbs.extend_from_slice(&der_name_cn("warp")); // subject
    tbs.extend_from_slice(&build_spki(&key.public_point));
    // [3] EXPLICIT extensions
    let mut extensions = Vec::new();
    // basicConstraints critical, CA:FALSE（空 SEQUENCE）
    let mut bc = der_oid(&[0x55, 0x1D, 0x13]);
    bc.extend_from_slice(&der_tlv(0x01, &[0xFF]));
    bc.extend_from_slice(&der_tlv(0x04, &der_tlv(0x30, &[])));
    extensions.extend_from_slice(&der_tlv(0x30, &bc));
    // keyUsage critical, digitalSignature（bit 0）
    let mut ku = der_oid(&[0x55, 0x1D, 0x0F]);
    ku.extend_from_slice(&der_tlv(0x01, &[0xFF]));
    ku.extend_from_slice(&der_tlv(0x04, &der_tlv(0x03, &[0x07, 0x80])));
    extensions.extend_from_slice(&der_tlv(0x30, &ku));
    tbs.extend_from_slice(&der_tlv(
        0xA3,
        &der_tlv(0x30, &extensions),
    ));
    let tbs_der = der_tlv(0x30, &tbs);

    let rng = ring::rand::SystemRandom::new();
    let key_pair = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &key.pkcs8_der,
        &rng,
    )
    .map_err(|_| {
        "WARP private-key 与公钥不一致（ring 建钥校验失败），请核对私钥"
            .to_string()
    })?;
    let signature = key_pair
        .sign(&rng, &tbs_der)
        .map_err(|_| "WARP 客户端证书自签失败".to_string())?;
    let mut sig_bits = vec![0u8];
    sig_bits.extend_from_slice(signature.as_ref());
    let mut cert_body = tbs_der;
    cert_body.extend_from_slice(&alg_id);
    cert_body.extend_from_slice(&der_tlv(0x03, &sig_bits));
    Ok(der_tlv(0x30, &cert_body))
}

// MARK: - mTLS rustls 配置（SPKI pin verifier + 客户端证书）

#[derive(Debug)]
struct WarpPinVerifier {
    expected_spki: Vec<u8>,
}

impl rustls::client::danger::ServerCertVerifier for WarpPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<
        rustls::client::danger::ServerCertVerified,
        rustls::Error,
    > {
        // pin 即身份：不走 WebPKI 链、不查名称/有效期；
        // CertificateVerify 签名在 verify_tls13_signature
        // 仍完整校验，防冒充 endpoint。
        if spki_pin_matches(end_entity.as_ref(), &self.expected_spki) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "WARP 服务端公钥与 endpoint-public-key 不符（endpoint 可能已轮换或配置错误）"
                    .into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
    {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
    {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(
        &self,
    ) -> Vec<rustls::SignatureScheme> {
        // endpoint 公钥为 P-256，CertificateVerify 只可能
        // 是 ecdsa_secp256r1_sha256，收窄声明面。
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn build_tls_config(
    cfg: &NodeConfig,
    key: &DeviceKey,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let expected_spki = parse_endpoint_pub_key(&cfg.endpoint_pub_key)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let cert_der = build_self_signed_cert(key, now_unix)?;
    let provider =
        Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("WARP TLS 版本配置失败：{e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(WarpPinVerifier {
            expected_spki,
        }))
        .with_client_auth_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der)],
            rustls::pki_types::PrivateKeyDer::Pkcs8(
                key.pkcs8_der.clone().into(),
            ),
        )
        .map_err(|e| format!("WARP 客户端证书配置失败：{e}"))?;
    config.alpn_protocols = vec![b"h3".to_vec()];
    // 禁会话恢复：每次拨号完整 mTLS + pin 校验，
    // 不让 PSK 恢复跳过服务端身份复核。
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

// MARK: - CONNECT-IP datagram / capsule 编解码

/// QUIC DATAGRAM 载荷：quarter stream id + context ID 0
/// + IP 包（RFC 9297 §2.1 / RFC 9484 §6）。
fn encode_datagram(quarter_stream_id: u64, packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(packet.len() + 16);
    encode_varint(quarter_stream_id, &mut out);
    encode_varint(0, &mut out);
    out.extend_from_slice(packet);
    out
}

/// 解码 datagram 头，返回 (quarter, context, IP 包)。
fn decode_datagram(data: &[u8]) -> Option<(u64, u64, &[u8])> {
    let (quarter, used) = decode_varint(data)?;
    let (context, used2) = decode_varint(&data[used..])?;
    Some((quarter, context, &data[used + used2..]))
}

/// capsule 类型（RFC 9297 / RFC 9484 §4）。
mod capsule_type {
    pub const DATAGRAM: u64 = 0x00;
    pub const ADDRESS_ASSIGN: u64 = 0x01;
    pub const ADDRESS_REQUEST: u64 = 0x02;
    pub const ROUTE_ADVERTISEMENT: u64 = 0x03;
}

/// capsule 流增量解析器：缓冲上限封顶，超限明确报错
/// （引擎据此断开，不无界累积）。
struct CapsuleParser {
    buffer: Vec<u8>,
}

impl CapsuleParser {
    fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    fn reset(&mut self) {
        self.buffer.clear();
        // 突发大 capsule 扩出的容量不跨连接常驻。
        if self.buffer.capacity() > 32 * 1024 {
            self.buffer.shrink_to_fit();
        }
    }

    /// 喂入一段 DATA 载荷，返回完整 capsule 列表
    /// (type, body)。
    fn feed(
        &mut self,
        data: &[u8],
    ) -> Result<Vec<(u64, Vec<u8>)>, String> {
        if self.buffer.len() + data.len() > MAX_CAPSULE_BUFFER {
            return Err("WARP capsule 缓冲超限（服务端数据异常）".into());
        }
        self.buffer.extend_from_slice(data);
        let mut capsules = Vec::new();
        loop {
            let Some((kind, used)) = decode_varint(&self.buffer)
            else {
                break;
            };
            let Some((length, used2)) =
                decode_varint(&self.buffer[used..])
            else {
                break;
            };
            if length > MAX_CAPSULE_LEN {
                return Err(format!(
                    "WARP capsule 过大（type={kind} len={length}），断开"
                ));
            }
            let total = used + used2 + length as usize;
            if self.buffer.len() < total {
                break;
            }
            let body: Vec<u8> = self
                .buffer
                .drain(..total)
                .skip(used + used2)
                .collect();
            capsules.push((kind, body));
            if capsules.len() > 64 {
                return Err("WARP capsule 单批过多，断开".into());
            }
        }
        if self.buffer.is_empty()
            && self.buffer.capacity() > 32 * 1024
        {
            self.buffer.shrink_to_fit();
        }
        Ok(capsules)
    }
}

/// ADDRESS_ASSIGN body 解析（RFC 9484 §4.1）：
/// 重复 { Request ID varint, IP Version u8, Address,
/// Prefix Length u8 }。仅作记录/测试，地址以配置为准；
/// 解析失败返回已解析部分（不因控制 capsule 形态
/// 差异断开隧道）。
fn parse_address_assign(body: &[u8]) -> Vec<(u64, IpAddr, u8)> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < body.len() {
        let Some((request_id, used)) = decode_varint(&body[offset..])
        else {
            break;
        };
        offset += used;
        let Some(version) = body.get(offset).copied() else {
            break;
        };
        offset += 1;
        let addr_len = match version {
            4 => 4,
            6 => 16,
            _ => break,
        };
        if offset + addr_len + 1 > body.len() {
            break;
        }
        let ip = if version == 4 {
            IpAddr::V4(Ipv4Addr::new(
                body[offset],
                body[offset + 1],
                body[offset + 2],
                body[offset + 3],
            ))
        } else {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[offset..offset + 16]);
            IpAddr::V6(Ipv6Addr::from(octets))
        };
        offset += addr_len;
        let prefix = body[offset];
        offset += 1;
        out.push((request_id, ip, prefix));
        if out.len() > 32 {
            break;
        }
    }
    out
}

/// HTTP/3 SETTINGS 载荷解析：(id, value) varint 对。
fn parse_settings_payload(payload: &[u8]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < payload.len() {
        let Some((id, used)) = decode_varint(&payload[offset..])
        else {
            break;
        };
        offset += used;
        let Some((value, used)) = decode_varint(&payload[offset..])
        else {
            break;
        };
        offset += used;
        out.push((id, value));
        if out.len() > 64 {
            break;
        }
    }
    out
}

// MARK: - 拨号（QUIC + mTLS + 扩展 CONNECT）

/// 已建立的 WARP 隧道连接。send/control 保活 CONNECT
/// 请求流与控制/QPACK 流（drop 发送半部会 FIN，
/// 服务端可能随即关闭隧道）。
struct WarpConn {
    conn: quinn::Connection,
    _endpoint: Arc<quinn::Endpoint>,
    quarter_stream_id: u64,
    _request_send: quinn::SendStream,
    _control_streams: Vec<quinn::SendStream>,
}

enum Internal {
    DialDone {
        gen: u64,
        result: Result<WarpConn, String>,
    },
    Datagram {
        gen: u64,
        data: Bytes,
    },
    CapsuleData {
        gen: u64,
        data: Bytes,
    },
    /// capsule 流结束 / datagram 接收失败 / QUIC 连接关闭。
    StreamClosed {
        gen: u64,
        reason: String,
    },
}

fn build_quic_client_config(
    cfg: &NodeConfig,
    tls: Arc<rustls::ClientConfig>,
) -> Result<quinn::ClientConfig, String> {
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(
        (*tls).clone(),
    )
    .map_err(|e| format!("WARP TLS 配置失败：{e}"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(90)).unwrap(),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(20)));
    transport.datagram_receive_buffer_size(Some(
        crate::quic_client::QUIC_DATAGRAM_BUFFER,
    ));
    transport.datagram_send_buffer_size(
        crate::quic_client::QUIC_DATAGRAM_BUFFER,
    );
    // 隧道 MTU 1280 的 IP 包 + datagram/QUIC 开销需路径
    // MTU 约 1380；initial_mtu 按 MTU+100 估计，避免
    // MTU 发现完成前大包全丢（黑洞检测会下调估计）。
    let initial_mtu = (effective_mtu(cfg) + 100).clamp(1200, 1500);
    transport.initial_mtu(initial_mtu as u16);
    crate::quic_client::apply_quic_windows(&mut transport);
    transport.max_concurrent_bidi_streams(4u32.into());
    transport.max_concurrent_uni_streams(16u32.into());
    client.transport_config(Arc::new(transport));
    Ok(client)
}

/// 读单向流首个 varint（流类型），增量缓冲。
async fn read_stream_type(
    recv: &mut quinn::RecvStream,
    buffer: &mut Vec<u8>,
) -> Option<u64> {
    loop {
        if let Some((value, used)) = decode_varint(buffer) {
            buffer.drain(..used);
            return Some(value);
        }
        if buffer.len() > 8 {
            return None;
        }
        let mut chunk = [0u8; 1024];
        match recv.read(&mut chunk).await {
            Ok(Some(n)) => buffer.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    }
}

/// 服务端单向流处理：控制流解析 SETTINGS 后经 oneshot
/// 回报（只报一次），其余流（QPACK/未知）排空丢弃。
/// 逐块丢弃、内存有界；流数由 transport 上限封顶。
async fn drain_uni_stream(
    mut recv: quinn::RecvStream,
    settings_tx: Option<
        tokio::sync::oneshot::Sender<Vec<(u64, u64)>>,
    >,
) {
    let mut buffer: Vec<u8> = Vec::new();
    let Some(stream_type) = read_stream_type(&mut recv, &mut buffer).await
    else {
        return;
    };
    if stream_type != 0x00 {
        // QPACK encoder/decoder 或未知流：排空。
        let mut chunk = [0u8; 4096];
        loop {
            match recv.read(&mut chunk).await {
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
        return;
    }
    // 控制流：帧序列，首个 SETTINGS（0x04）回报后继续排空
    // （GOAWAY 等忽略，连接关闭由 closed watcher 上报）。
    let mut settings_tx = settings_tx;
    loop {
        // 凑齐帧头（type+length varint）。
        let frame = loop {
            if let Some((kind, used)) = decode_varint(&buffer) {
                if let Some((length, used2)) =
                    decode_varint(&buffer[used..])
                {
                    if length > 64 * 1024 {
                        return;
                    }
                    break (kind, used + used2, length as usize);
                }
            }
            if buffer.len() > 16 {
                return;
            }
            let mut chunk = [0u8; 4096];
            match recv.read(&mut chunk).await {
                Ok(Some(n)) => buffer.extend_from_slice(&chunk[..n]),
                _ => return,
            }
        };
        let (kind, header_len, length) = frame;
        while buffer.len() < header_len + length {
            let mut chunk = [0u8; 4096];
            match recv.read(&mut chunk).await {
                Ok(Some(n)) => buffer.extend_from_slice(&chunk[..n]),
                _ => return,
            }
            if buffer.len() > 128 * 1024 {
                return;
            }
        }
        let payload: Vec<u8> = buffer
            .drain(..header_len + length)
            .skip(header_len)
            .collect();
        if kind == 0x04 {
            if let Some(tx) = settings_tx.take() {
                let _ = tx.send(parse_settings_payload(&payload));
            }
        }
    }
}

async fn dial_once(
    cfg: &NodeConfig,
    tls: Arc<rustls::ClientConfig>,
    socket_factory: &Option<SocketFactory>,
    addr: SocketAddr,
    gen: u64,
    internal_tx: &mpsc::Sender<Internal>,
) -> Result<WarpConn, String> {
    let client = build_quic_client_config(cfg, tls)?;
    let relay_socket = match &cfg.underlying {
        Some(underlying) => Some(
            crate::chain::open_udp_relay_socket(underlying, addr)
                .await
                .map_err(|e| {
                    format!("WARP underlying-proxy UDP 中继失败：{e}")
                })?,
        ),
        None => None,
    };
    let endpoint = match (&relay_socket, socket_factory) {
        (Some(_), _) | (None, Some(_)) => {
            let socket = match &relay_socket {
                Some(socket) => socket.clone(),
                None => socket_factory.as_ref().unwrap()(),
            };
            let runtime = quinn::default_runtime()
                .ok_or_else(|| "quinn runtime 不可用".to_string())?;
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                socket,
                runtime,
            )
            .map_err(|e| format!("WARP QUIC endpoint 失败：{e}"))?
        }
        (None, None) => {
            let bind: SocketAddr = if addr.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            quinn::Endpoint::client(bind)
                .map_err(|e| format!("WARP QUIC endpoint 失败：{e}"))?
        }
    };
    let conn = tokio::time::timeout(
        IO_TIMEOUT,
        endpoint
            .connect_with(client, addr, effective_sni(cfg))
            .map_err(|e| format!("WARP QUIC 连接发起失败：{e}"))?,
    )
    .await
    .map_err(|_| "WARP QUIC 握手超时（检查 endpoint 地址/端口与网络）".to_string())?
    .map_err(|e| format!("WARP QUIC 握手失败：{e}"))?;

    let result = async {
        // 控制流 + SETTINGS：enable-connect-protocol(0x08)=1、
        // h3-datagram(0x33)=1、max-field-section-size 64K。
        let mut control = conn
            .open_uni()
            .await
            .map_err(|e| format!("WARP HTTP/3 控制流打开失败：{e}"))?;
        let mut settings_payload = Vec::new();
        for (id, value) in [(0x08u64, 1u64), (0x33, 1), (0x06, 65536)]
        {
            encode_varint(id, &mut settings_payload);
            encode_varint(value, &mut settings_payload);
        }
        let mut control_data = vec![0x00];
        encode_varint(0x04, &mut control_data);
        encode_varint(settings_payload.len() as u64, &mut control_data);
        control_data.extend_from_slice(&settings_payload);
        control
            .write_all(&control_data)
            .await
            .map_err(|e| format!("WARP HTTP/3 SETTINGS 发送失败：{e}"))?;
        let mut qpack_enc = conn
            .open_uni()
            .await
            .map_err(|e| format!("WARP QPACK encoder 流打开失败：{e}"))?;
        qpack_enc
            .write_all(&[0x02])
            .await
            .map_err(|e| format!("WARP QPACK encoder 流发送失败：{e}"))?;
        let mut qpack_dec = conn
            .open_uni()
            .await
            .map_err(|e| format!("WARP QPACK decoder 流打开失败：{e}"))?;
        qpack_dec
            .write_all(&[0x03])
            .await
            .map_err(|e| format!("WARP QPACK decoder 流发送失败：{e}"))?;

        // 服务端单向流：控制流 SETTINGS 回报 + 其余排空。
        let (settings_tx, settings_rx) =
            tokio::sync::oneshot::channel::<Vec<(u64, u64)>>();
        {
            let conn2 = conn.clone();
            tokio::spawn(async move {
                let mut settings_tx = Some(settings_tx);
                while let Ok(recv) = conn2.accept_uni().await {
                    tokio::spawn(drain_uni_stream(
                        recv,
                        settings_tx.take(),
                    ));
                }
            });
        }
        // 等服务端 SETTINGS（RFC 9220 扩展 CONNECT 前置）：
        // 明确禁用则报错；超时不阻塞（部分服务端不发或
        // 迟发，CONNECT 本身成败才是准绳）。
        if let Ok(Ok(settings)) = tokio::time::timeout(
            Duration::from_secs(5),
            settings_rx,
        )
        .await
        {
            for (id, value) in &settings {
                if *id == 0x08 && *value == 0 {
                    return Err(
                        "WARP 服务端未启用扩展 CONNECT（SETTINGS enable-connect-protocol=0）"
                            .into(),
                    );
                }
                if *id == 0x33 && *value == 0 {
                    return Err(
                        "WARP 服务端未启用 HTTP Datagram（SETTINGS h3-datagram=0）"
                            .into(),
                    );
                }
            }
        }

        // 扩展 CONNECT 请求流。
        let (mut send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| format!("WARP CONNECT 流打开失败：{e}"))?;
        let quarter_stream_id = send.id().index();
        let header_block = crate::masque::qpack_encode_headers(&[
            (":method", "CONNECT"),
            (":protocol", PROTOCOL),
            (":scheme", "https"),
            (":authority", AUTHORITY),
            (":path", "/"),
            ("capsule-protocol", "?1"),
        ]);
        let mut frame = Vec::new();
        encode_varint(0x01, &mut frame); // HEADERS
        encode_varint(header_block.len() as u64, &mut frame);
        frame.extend_from_slice(&header_block);
        send.write_all(&frame)
            .await
            .map_err(|e| format!("WARP CONNECT 发送失败：{e}"))?;
        let mut recv = RawH3Recv::new(recv);
        let response_headers = tokio::time::timeout(
            IO_TIMEOUT,
            recv.read_response_headers(),
        )
        .await
        .map_err(|_| "WARP CONNECT 响应超时".to_string())??;
        let status = response_headers
            .iter()
            .find(|(name, _)| name == ":status")
            .and_then(|(_, value)| value.parse::<u16>().ok())
            .ok_or("WARP CONNECT 响应缺 :status")?;
        if status != 200 {
            return Err(format!(
                "WARP CONNECT 被拒（HTTP {status}，检查设备私钥/注册状态与 endpoint 公钥）"
            ));
        }

        // 回程三路转发任务：datagram / capsule 流 / 连接关闭。
        {
            let conn2 = conn.clone();
            let tx = internal_tx.clone();
            tokio::spawn(async move {
                loop {
                    match conn2.read_datagram().await {
                        Ok(data) => {
                            if tx
                                .send(Internal::Datagram { gen, data })
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        Err(e) => {
                            let _ = tx
                                .send(Internal::StreamClosed {
                                    gen,
                                    reason: format!(
                                        "WARP datagram 接收失败：{e}"
                                    ),
                                })
                                .await;
                            return;
                        }
                    }
                }
            });
        }
        {
            let tx = internal_tx.clone();
            tokio::spawn(async move {
                let mut recv = recv;
                loop {
                    match recv.next_data().await {
                        Ok(Some(data)) => {
                            if tx
                                .send(Internal::CapsuleData { gen, data })
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        Ok(None) => {
                            let _ = tx
                                .send(Internal::StreamClosed {
                                    gen,
                                    reason:
                                        "WARP CONNECT-IP 流被服务端关闭"
                                            .into(),
                                })
                                .await;
                            return;
                        }
                        Err(e) => {
                            let _ = tx
                                .send(Internal::StreamClosed {
                                    gen,
                                    reason: format!(
                                        "WARP capsule 流接收失败：{e}"
                                    ),
                                })
                                .await;
                            return;
                        }
                    }
                }
            });
        }
        {
            let conn2 = conn.clone();
            let tx = internal_tx.clone();
            tokio::spawn(async move {
                let reason = conn2.closed().await;
                let _ = tx
                    .send(Internal::StreamClosed {
                        gen,
                        reason: format!("WARP QUIC 连接关闭：{reason}"),
                    })
                    .await;
            });
        }

        Ok::<_, String>(WarpConn {
            conn: conn.clone(),
            _endpoint: Arc::new(endpoint),
            quarter_stream_id,
            _request_send: send,
            _control_streams: vec![control, qpack_enc, qpack_dec],
        })
    }
    .await;
    if result.is_err() {
        conn.close(0u32.into(), b"warp dial failed");
    }
    result
}

async fn dial(
    cfg: NodeConfig,
    tls: Arc<rustls::ClientConfig>,
    socket_factory: Option<SocketFactory>,
    gen: u64,
    internal_tx: mpsc::Sender<Internal>,
) -> Result<WarpConn, String> {
    let port = effective_port(&cfg);
    let addrs = crate::dns_cache::lookup(&cfg.host, port).await?;
    let mut last_error = String::new();
    for addr in addrs.iter().take(4) {
        match dial_once(
            &cfg,
            tls.clone(),
            &socket_factory,
            *addr,
            gen,
            &internal_tx,
        )
        .await
        {
            Ok(conn) => return Ok(conn),
            Err(e) => last_error = e,
        }
    }
    crate::dns_cache::invalidate(&cfg.host, port);
    Err(last_error)
}

// MARK: - 引擎（共享连接 + WgStack，单 tokio 任务）

enum ConnState {
    None,
    Connecting { gen: u64 },
    Connected { gen: u64, conn: WarpConn },
}

pub struct WarpEngine {
    cfg: NodeConfig,
    sink: EventSink,
    stack: WgStack,
    mtu: usize,
    tls: Arc<rustls::ClientConfig>,
    socket_factory: Option<SocketFactory>,
    state: ConnState,
    next_gen: u64,
    /// TCP 连接 id -> 是否已 Connected（失败上报口径同 WG）。
    tcp_connected: HashMap<u64, bool>,
    /// UDP 会话 id 集合与其中尚未上报 Connected 的子集
    /// （隧道建立后才上报 UDP Connected）。
    udp_open: HashSet<u64>,
    udp_pending: HashSet<u64>,
    probes: HashSet<u64>,
    queued_packets: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    capsule_parser: CapsuleParser,
    /// 控制 capsule 计数（ADDRESS_ASSIGN 等，记录忽略）。
    control_capsules: u64,
    /// 超限/队列满丢弃的 IP 包计数（节流上报）。
    dropped_packets: u64,
    last_activity: Instant,
    poll_packets: Vec<Vec<u8>>,
    poll_events: Vec<StackEvent>,
}

impl WarpEngine {
    pub fn new(
        cfg: NodeConfig,
        sink: EventSink,
        socket_factory: Option<SocketFactory>,
    ) -> Result<Self, String> {
        validate_config(&cfg)?;
        let key = parse_private_key(&cfg.private_key)?;
        let tls = build_tls_config(&cfg, &key)?;
        let mtu = effective_mtu(&cfg);
        let self_v4 = parse_self_ip_v4(&cfg.self_ip);
        let self_v6 = parse_self_ip_v6(&cfg.self_ip_v6);
        Ok(Self {
            cfg,
            sink,
            stack: WgStack::new(self_v4, self_v6, mtu),
            mtu,
            tls,
            socket_factory,
            state: ConnState::None,
            next_gen: 1,
            tcp_connected: HashMap::new(),
            udp_open: HashSet::new(),
            udp_pending: HashSet::new(),
            probes: HashSet::new(),
            queued_packets: VecDeque::new(),
            queued_bytes: 0,
            capsule_parser: CapsuleParser::new(),
            control_capsules: 0,
            dropped_packets: 0,
            last_activity: Instant::now(),
            poll_packets: Vec::new(),
            poll_events: Vec::new(),
        })
    }

    fn is_connected(&self) -> bool {
        matches!(self.state, ConnState::Connected { .. })
    }

    fn has_demand(&self) -> bool {
        !self.tcp_connected.is_empty()
            || !self.udp_open.is_empty()
            || !self.probes.is_empty()
    }

    /// 懒连接：无连接且有需求时发起拨号（等待者已登记
    /// 在 tcp/udp/probes 表中，拨号结果统一分发）。
    fn ensure_tunnel(&mut self, internal_tx: &mpsc::Sender<Internal>) {
        if !matches!(self.state, ConnState::None) {
            return;
        }
        let gen = self.next_gen;
        self.next_gen += 1;
        self.state = ConnState::Connecting { gen };
        self.last_activity = Instant::now();
        let cfg = self.cfg.clone();
        let tls = self.tls.clone();
        let factory = self.socket_factory.clone();
        let tx = internal_tx.clone();
        tokio::spawn(async move {
            let result = dial(cfg, tls, factory, gen, tx.clone()).await;
            let _ = tx
                .send(Internal::DialDone { gen, result })
                .await;
        });
    }

    fn report_drop(&mut self, reason: &str) {
        self.dropped_packets += 1;
        // 节流：1/10/100/... 与每 1000 次上报引擎级事件
        // （conn_id=0，Swift 记日志），不刷屏。
        let n = self.dropped_packets;
        if n == 1
            || n == 10
            || n == 100
            || n % 1000 == 0
        {
            (self.sink)(
                0,
                Event::Error(format!(
                    "WARP 已丢弃 {n} 个 IP 包（{reason}）"
                )),
            );
        }
    }

    /// 发送一个内层 IP 包。返回 Some(reason) 表示隧道
    /// 已不可用、调用方应在当前批处理后断开并失败全部
    /// 连接（避免事件迭代中重入 fail_all）。
    fn send_ip_packet(&mut self, packet: Vec<u8>) -> Option<String> {
        if packet.len() > self.mtu {
            self.report_drop("超过隧道 MTU");
            return None;
        }
        match &self.state {
            ConnState::Connected { conn, .. } => {
                let datagram =
                    encode_datagram(conn.quarter_stream_id, &packet);
                if let Some(max) = conn.conn.max_datagram_size() {
                    if datagram.len() > max {
                        self.report_drop(
                            "超过当前 QUIC datagram 上限（路径 MTU 估计不足）",
                        );
                        return None;
                    }
                }
                match conn.conn.send_datagram(Bytes::from(datagram)) {
                    Ok(()) => {
                        self.last_activity = Instant::now();
                        None
                    }
                    Err(quinn::SendDatagramError::TooLarge) => {
                        self.report_drop("QUIC datagram 过大");
                        None
                    }
                    Err(
                        quinn::SendDatagramError::UnsupportedByPeer,
                    )
                    | Err(quinn::SendDatagramError::Disabled) => Some(
                        "WARP 服务端未启用 QUIC DATAGRAM，CONNECT-IP 不可用"
                            .into(),
                    ),
                    Err(quinn::SendDatagramError::ConnectionLost(
                        e,
                    )) => Some(format!("WARP QUIC 连接丢失：{e}")),
                }
            }
            _ => {
                if self.queued_packets.len() >= MAX_QUEUED_PACKETS
                    || self.queued_bytes + packet.len()
                        > MAX_QUEUED_BYTES
                {
                    self.report_drop("隧道建立前排队已满");
                    return None;
                }
                self.queued_bytes += packet.len();
                self.queued_packets.push_back(packet);
                None
            }
        }
    }

    /// 全部现有连接失败上报并清理（拨号失败/断线共用）：
    /// 未 Connected 的 TCP/UDP/Probe 报 Error(原因)，
    /// 已 Connected 的 TCP/UDP 报 Closed。
    fn fail_all(&mut self, reason: &str) {
        let tcp_ids: Vec<(u64, bool)> = self
            .tcp_connected
            .drain()
            .collect();
        for (id, was_connected) in tcp_ids {
            self.stack.cancel(id);
            if was_connected {
                (self.sink)(id, Event::Closed);
            } else {
                (self.sink)(id, Event::Error(reason.to_string()));
            }
        }
        let udp_ids: Vec<u64> = self.udp_open.drain().collect();
        for id in udp_ids {
            self.stack.cancel(id);
            if self.udp_pending.remove(&id) {
                (self.sink)(id, Event::Error(reason.to_string()));
            } else {
                (self.sink)(id, Event::Closed);
            }
        }
        self.udp_pending.clear();
        let probe_ids: Vec<u64> = self.probes.drain().collect();
        for id in probe_ids {
            (self.sink)(id, Event::Error(reason.to_string()));
        }
        self.queued_packets.clear();
        self.queued_bytes = 0;
        self.capsule_parser.reset();
    }

    /// 断开当前连接（若 gen 匹配）并失败全部连接。
    fn disconnect(&mut self, gen: u64, reason: &str) {
        let current_gen = match &self.state {
            ConnState::None => return,
            ConnState::Connecting { gen } => *gen,
            ConnState::Connected { gen, .. } => *gen,
        };
        if current_gen != gen {
            return;
        }
        if let ConnState::Connected { conn, .. } =
            std::mem::replace(&mut self.state, ConnState::None)
        {
            conn.conn.close(0u32.into(), b"warp disconnect");
        } else {
            self.state = ConnState::None;
        }
        self.fail_all(reason);
    }

    fn on_dial_done(
        &mut self,
        gen: u64,
        result: Result<WarpConn, String>,
    ) {
        match &self.state {
            ConnState::Connecting { gen: current } if *current == gen => {}
            _ => {
                // 过期拨号结果（已被取代）：关掉不用。
                if let Ok(conn) = result {
                    conn.conn.close(0u32.into(), b"warp stale dial");
                }
                return;
            }
        }
        match result {
            Ok(conn) => {
                self.state = ConnState::Connected { gen, conn };
                self.last_activity = Instant::now();
                self.capsule_parser.reset();
                // 排队包先行（SYN 等），再上报等待者就绪。
                let queued: Vec<Vec<u8>> =
                    self.queued_packets.drain(..).collect();
                self.queued_bytes = 0;
                let mut disconnect_reason = None;
                for packet in queued {
                    if let Some(reason) = self.send_ip_packet(packet)
                    {
                        disconnect_reason = Some(reason);
                        break;
                    }
                }
                if let Some(reason) = disconnect_reason {
                    self.disconnect(gen, &reason);
                    return;
                }
                let pending: Vec<u64> =
                    self.udp_pending.drain().collect();
                for id in pending {
                    (self.sink)(id, Event::Connected);
                }
                let probes: Vec<u64> = self.probes.drain().collect();
                for id in probes {
                    (self.sink)(id, Event::Connected);
                }
                self.poll_stack();
            }
            Err(reason) => {
                self.state = ConnState::None;
                self.fail_all(&reason);
            }
        }
    }

    fn poll_stack(&mut self) {
        let mut packets = std::mem::take(&mut self.poll_packets);
        let mut events = std::mem::take(&mut self.poll_events);
        self.stack.poll_into(&mut packets, &mut events);
        let mut disconnect_reason: Option<String> = None;
        for packet in packets.drain(..) {
            if disconnect_reason.is_none() {
                disconnect_reason = self.send_ip_packet(packet);
            }
        }
        for event in events.drain(..) {
            match event {
                StackEvent::TcpConnected { id } => {
                    if self.tcp_connected.contains_key(&id) {
                        self.tcp_connected.insert(id, true);
                        (self.sink)(id, Event::Connected);
                    }
                }
                StackEvent::TcpAccepted { id, .. } => {
                    // WARP 无入站监听语义：直接关闭，
                    // 不转发本机服务、不交规则层。
                    self.stack.cancel(id);
                }
                StackEvent::TcpData { id, data } => {
                    if self.tcp_connected.contains_key(&id) {
                        (self.sink)(
                            id,
                            Event::Data(Bytes::from(data)),
                        );
                    }
                }
                StackEvent::TcpClosed { id } => {
                    if let Some(was_connected) =
                        self.tcp_connected.remove(&id)
                    {
                        if was_connected {
                            (self.sink)(id, Event::Closed);
                        } else {
                            (self.sink)(
                                id,
                                Event::Error(
                                    "WARP TCP 连接失败或超时（检查目标可达性与隧道状态）"
                                        .into(),
                                ),
                            );
                        }
                    }
                }
                StackEvent::TcpWritable { id } => {
                    if self.tcp_connected.contains_key(&id) {
                        (self.sink)(id, Event::Writable);
                    }
                }
                StackEvent::UdpData { id, data } => {
                    if self.udp_open.contains(&id) {
                        (self.sink)(
                            id,
                            Event::UdpData(Bytes::from(data)),
                        );
                    }
                }
            }
        }
        self.poll_packets = packets;
        self.poll_events = events;
        if let Some(reason) = disconnect_reason {
            if let ConnState::Connected { gen, .. } = &self.state {
                let gen = *gen;
                self.disconnect(gen, &reason);
            }
        }
    }

    async fn start_connect(
        &mut self,
        conn_id: u64,
        target_host: String,
        target_port: u16,
        is_tcp: bool,
        internal_tx: &mpsc::Sender<Internal>,
    ) {
        // 重复 conn_id 先清旧状态，避免串话。
        self.stack.cancel(conn_id);
        self.tcp_connected.remove(&conn_id);
        self.udp_open.remove(&conn_id);
        self.udp_pending.remove(&conn_id);
        self.probes.remove(&conn_id);

        // 目标解析：IP 字面量直达；域名本地解析
        // （dns_cache::lookup，见文件头边界说明）。
        let ip = if let Ok(ip) = target_host.parse::<IpAddr>() {
            ip
        } else {
            match crate::dns_cache::lookup(&target_host, target_port)
                .await
            {
                Ok(addrs) => {
                    let has_v4 = !self.cfg.self_ip.trim().is_empty();
                    let has_v6 =
                        !self.cfg.self_ip_v6.trim().is_empty();
                    let usable: Vec<IpAddr> = addrs
                        .iter()
                        .map(|addr| addr.ip())
                        .filter(|ip| {
                            (ip.is_ipv4() && has_v4)
                                || (ip.is_ipv6() && has_v6)
                        })
                        .collect();
                    let picked = if self.cfg.prefer_ipv6 {
                        usable
                            .iter()
                            .find(|ip| ip.is_ipv6())
                            .or_else(|| usable.first())
                    } else {
                        usable
                            .iter()
                            .find(|ip| ip.is_ipv4())
                            .or_else(|| usable.first())
                    };
                    match picked {
                        Some(ip) => *ip,
                        None => {
                            (self.sink)(
                                conn_id,
                                Event::Error(format!(
                                    "WARP 解析 {target_host} 无可用地址（隧道只配了{}地址）",
                                    if has_v4 && !has_v6 {
                                        " IPv4 "
                                    } else if has_v6 && !has_v4 {
                                        " IPv6 "
                                    } else {
                                        ""
                                    }
                                )),
                            );
                            return;
                        }
                    }
                }
                Err(e) => {
                    (self.sink)(conn_id, Event::Error(e));
                    return;
                }
            }
        };
        // 目标族与隧道地址族不一致时栈无源地址，明确报错。
        if ip.is_ipv4() && self.cfg.self_ip.trim().is_empty() {
            (self.sink)(
                conn_id,
                Event::Error(
                    "WARP 隧道未配 self-ip（IPv4），无法连接 IPv4 目标"
                        .into(),
                ),
            );
            return;
        }
        if ip.is_ipv6() && self.cfg.self_ip_v6.trim().is_empty() {
            (self.sink)(
                conn_id,
                Event::Error(
                    "WARP 隧道未配 self-ip-v6（IPv6），无法连接 IPv6 目标"
                        .into(),
                ),
            );
            return;
        }
        let result = if is_tcp {
            self.tcp_connected.insert(conn_id, false);
            self.stack.connect_tcp(conn_id, ip, target_port)
        } else {
            let result = self.stack.open_udp(conn_id, ip, target_port);
            if result.is_ok() {
                self.udp_open.insert(conn_id);
                if self.is_connected() {
                    (self.sink)(conn_id, Event::Connected);
                } else {
                    self.udp_pending.insert(conn_id);
                }
            }
            result
        };
        if let Err(e) = result {
            self.tcp_connected.remove(&conn_id);
            self.udp_open.remove(&conn_id);
            self.udp_pending.remove(&conn_id);
            (self.sink)(
                conn_id,
                Event::Error(e.replace("wireguard", "WARP")),
            );
            return;
        }
        self.last_activity = Instant::now();
        self.ensure_tunnel(internal_tx);
        self.poll_stack();
    }

    fn handle_datagram(&mut self, gen: u64, data: Bytes) {
        let quarter = match &self.state {
            ConnState::Connected {
                gen: current,
                conn,
            } if *current == gen => conn.quarter_stream_id,
            _ => return,
        };
        let Some((packet_quarter, context, packet)) =
            decode_datagram(&data)
        else {
            return;
        };
        if packet_quarter != quarter || context != 0 {
            return;
        }
        if packet.is_empty() || packet.len() > 65535 {
            return;
        }
        self.last_activity = Instant::now();
        self.stack.input_packet(packet.to_vec());
        self.poll_stack();
    }

    fn handle_capsule_data(&mut self, gen: u64, data: Bytes) {
        match &self.state {
            ConnState::Connected { gen: current, .. }
                if *current == gen => {}
            _ => return,
        }
        self.last_activity = Instant::now();
        let capsules = match self.capsule_parser.feed(&data) {
            Ok(capsules) => capsules,
            Err(reason) => {
                self.disconnect(gen, &reason);
                return;
            }
        };
        for (kind, body) in capsules {
            match kind {
                capsule_type::DATAGRAM => {
                    // DATAGRAM capsule 回程兜底：
                    // context ID 0 + IP 包。
                    if let Some((context, used)) =
                        decode_varint(&body)
                    {
                        if context == 0 && body.len() > used {
                            self.stack
                                .input_packet(body[used..].to_vec());
                        }
                    }
                }
                capsule_type::ADDRESS_ASSIGN => {
                    // 记录忽略：地址以配置为准。
                    let _assigned = parse_address_assign(&body);
                    self.control_capsules += 1;
                }
                capsule_type::ADDRESS_REQUEST
                | capsule_type::ROUTE_ADVERTISEMENT => {
                    self.control_capsules += 1;
                }
                _ => {
                    // 未知 capsule 按 RFC 9297 忽略。
                    self.control_capsules += 1;
                }
            }
        }
        self.poll_stack();
    }

    fn tick(&mut self, internal_tx: &mpsc::Sender<Internal>) {
        self.poll_stack();
        // 空闲无连接关闭省电：栈空、无等待者且超 idle 时长。
        // 关闭后下次需求懒重连；keepalive 只在连接存活期发。
        if self.is_connected()
            && !self.has_demand()
            && self.stack.is_empty()
            && self.last_activity.elapsed() > IDLE_CLOSE
        {
            if let ConnState::Connected { gen, .. } = &self.state {
                let gen = *gen;
                // 无等待者，fail_all 为空操作。
                self.disconnect(gen, "WARP 空闲关闭");
            }
            return;
        }
        // 有需求但无连接（断线清理后新需求已登记等异常路径）：
        // 兜底触发拨号。
        if matches!(self.state, ConnState::None) && self.has_demand() {
            self.ensure_tunnel(internal_tx);
        }
    }

    pub async fn run(mut self, mut cmd_rx: mpsc::Receiver<WgCmd>) {
        let (internal_tx, mut internal_rx) =
            mpsc::channel::<Internal>(INTERNAL_QUEUE);
        loop {
            // 自适应 tick：活跃 250ms（TCP 重传/延迟 ACK
            // 粒度，同 WG 引擎），连接空闲 1s，无连接 2s。
            let tick_after = if self.has_demand()
                || matches!(self.state, ConnState::Connecting { .. })
            {
                Duration::from_millis(250)
            } else if self.is_connected() {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(2)
            };
            tokio::select! {
                cmd = cmd_rx.recv() => {
                    match cmd {
                        None => {
                            if let ConnState::Connected { conn, .. } =
                                std::mem::replace(
                                    &mut self.state,
                                    ConnState::None,
                                )
                            {
                                conn.conn
                                    .close(0u32.into(), b"warp engine stop");
                            }
                            return;
                        }
                        Some(WgCmd::ProbeHandshake { conn_id }) => {
                            if self.is_connected() {
                                (self.sink)(conn_id, Event::Connected);
                            } else {
                                self.probes.insert(conn_id);
                                self.last_activity = Instant::now();
                                self.ensure_tunnel(&internal_tx);
                            }
                        }
                        Some(WgCmd::ConnectTcp {
                            conn_id,
                            target_host,
                            target_port,
                        }) => {
                            self.start_connect(
                                conn_id,
                                target_host,
                                target_port,
                                true,
                                &internal_tx,
                            )
                            .await;
                        }
                        Some(WgCmd::OpenUdp {
                            conn_id,
                            target_host,
                            target_port,
                        }) => {
                            self.start_connect(
                                conn_id,
                                target_host,
                                target_port,
                                false,
                                &internal_tx,
                            )
                            .await;
                        }
                        Some(WgCmd::TcpData { conn_id, data }) => {
                            self.stack.send_tcp(conn_id, &data);
                            self.poll_stack();
                        }
                        Some(WgCmd::TcpCloseWrite { conn_id }) => {
                            self.stack.close_write_tcp(conn_id);
                            self.poll_stack();
                        }
                        Some(WgCmd::TcpCancel { conn_id }) => {
                            self.probes.remove(&conn_id);
                            self.stack.cancel(conn_id);
                            self.tcp_connected.remove(&conn_id);
                            self.poll_stack();
                        }
                        Some(WgCmd::UdpData { conn_id, data }) => {
                            match self.stack.send_udp(conn_id, &data) {
                                Ok(()) => self.poll_stack(),
                                Err(e) if e.contains("不存在") => {
                                    (self.sink)(
                                        conn_id,
                                        Event::Error(
                                            e.replace(
                                                "wireguard",
                                                "WARP",
                                            ),
                                        ),
                                    );
                                }
                                // 缓冲满等单包失败丢包，
                                // 不终止 UDP 会话。
                                Err(_) => {}
                            }
                        }
                        Some(WgCmd::UdpCancel { conn_id }) => {
                            self.stack.cancel(conn_id);
                            self.udp_open.remove(&conn_id);
                            self.udp_pending.remove(&conn_id);
                        }
                        // 入站类命令 WARP 不适用，忽略。
                        Some(WgCmd::InboundLocal { .. })
                        | Some(WgCmd::InboundUdpReply { .. })
                        | Some(WgCmd::InboundUdpClosed { .. }) => {}
                    }
                }
                internal = internal_rx.recv() => {
                    match internal {
                        Some(Internal::DialDone { gen, result }) => {
                            self.on_dial_done(gen, result);
                        }
                        Some(Internal::Datagram { gen, data }) => {
                            self.handle_datagram(gen, data);
                        }
                        Some(Internal::CapsuleData { gen, data }) => {
                            self.handle_capsule_data(gen, data);
                        }
                        Some(Internal::StreamClosed { gen, reason }) => {
                            // 仅 Connected 态的关闭才失败全部；
                            // Connecting 态由 DialDone 分发结果，
                            // 避免拨号中途的流关闭抢先报错后
                            // DialDone 又重复分发。
                            if self.is_connected() {
                                self.disconnect(gen, &reason);
                            }
                        }
                        None => return,
                    }
                }
                _ = tokio::time::sleep(tick_after) => {
                    self.tick(&internal_tx);
                }
            }
        }
    }
}


// MARK: - underlying-proxy 前置（链式落地）
//
// 其他节点 underlying-proxy=WARP 节点时，TCP 经本节
// 共享引擎的内层 TCP 会话建连到主节点服务器（或目标），
// UDP（QUIC/WG 主节点的数据报）经内层 UDP 会话中继
// （chain::open_udp_relay_socket 分派）。与 Manager 的
// WARP 主节点引擎相互独立：同一 WARP 节点同时作主节点
// 与前置时会有两条 cf-connect-ip 连接（各自空闲关闭），
// 换取事件路由互不耦合；仅作前置时全程一条共享连接，
// 不逐连接重拨 QUIC（耗电/内存）。
//
// 边界：目标域名在本地解析（同主节点引擎，见文件头）；
// 接收队列有界，慢消费者积压超限时该连接明确失败，
// 不无界堆积撑爆隧道扩展内存，也不静默丢字节。

/// 链式共享引擎上限（不同 WARP 配置数）：超限明确
/// 报错，不无界新建 QUIC 连接。空闲引擎在下次取用时
/// 顺带回收（无常驻定时器）。
const MAX_CHAIN_ENGINES: usize = 4;
const CHAIN_ENGINE_IDLE: Duration = Duration::from_secs(180);
/// 每条链式 TCP 连接的事件队列（块数）：单块至多
/// 32KiB（WgStack poll 上限），最坏驻留约 2MiB/连接，
/// 正常泵持续消费远低于此；超限判慢消费者失败。
const CHAIN_EVENT_QUEUE: usize = 16;
/// UDP 中继回程队列（数据报数）：满时丢弃（UDP 语义）。
const CHAIN_UDP_QUEUE: usize = 256;
/// 单个 UDP 中继 socket 的目的地址会话上限（QUIC
/// port-hopping 换端口会产生新目的）：超限淘汰最久
/// 未用会话。
const MAX_CHAIN_UDP_DESTS: usize = 16;
/// 链式 TCP 写窗口：未被 Writable 确认的在途字节上限。
/// WgStack pending_send 上限 512KiB 且超限 abort 连接，
/// 此处取其一半并等待 Writable，把背压传回上层泵，
/// 不让上层把数据无界灌进栈。
const CHAIN_WRITE_WINDOW: usize = 256 * 1024;
const CHAIN_WRITE_CHUNK: usize = 16 * 1024;

struct ChainWriteState {
    inflight: std::sync::atomic::AtomicUsize,
    notify: tokio::sync::Notify,
}

struct ChainRoute {
    /// TCP 事件交付（UDP 路由为 None）。
    tcp_tx: Option<mpsc::Sender<Event>>,
    /// UDP 回程交付（目的地址, 载荷）。
    udp_tx: Option<mpsc::Sender<(SocketAddr, Bytes)>>,
    udp_dest: Option<SocketAddr>,
    /// UDP 会话表（socket 共享）：Error/Closed 时摘除
    /// 本会话，使下次 try_send 重建而非粘住死会话。
    udp_sessions: Option<
        Arc<std::sync::Mutex<HashMap<SocketAddr, (u64, Instant)>>>,
    >,
    /// UDP 建立结果（仅首个目的等待，其余为 None）。
    udp_status: Option<
        Arc<
            std::sync::Mutex<
                Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
            >,
        >,
    >,
    overflow: Arc<std::sync::atomic::AtomicBool>,
    write_state: Option<Arc<ChainWriteState>>,
}

struct ChainEngine {
    tx: mpsc::Sender<WgCmd>,
    routes: Arc<std::sync::Mutex<HashMap<u64, ChainRoute>>>,
    next_id: std::sync::atomic::AtomicU64,
    last_used: std::sync::Mutex<Instant>,
}

impl ChainEngine {
    fn alloc_id(&self) -> u64 {
        // 高位命名空间与 Manager/Swift conn_id 区分
        // （本引擎内独立路由，仅为日志可辨）。
        0x5741_5250_0000_0000
            | self
                .next_id
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    }
    fn touch(&self) {
        *self.last_used.lock().unwrap() = Instant::now();
    }
}

fn chain_engines() -> &'static std::sync::Mutex<
    HashMap<String, Arc<ChainEngine>>,
> {
    static ENGINES: std::sync::OnceLock<
        std::sync::Mutex<HashMap<String, Arc<ChainEngine>>>,
    > = std::sync::OnceLock::new();
    ENGINES.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// 测试注入的内存 UDP socket 工厂（生产恒为 None）。
#[cfg(test)]
static CHAIN_TEST_FACTORY: std::sync::Mutex<Option<SocketFactory>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
pub(crate) fn set_chain_test_factory(factory: Option<SocketFactory>) {
    *CHAIN_TEST_FACTORY.lock().unwrap() = factory;
    // 换工厂即清注册表，避免旧引擎（旧 hub）被复用串话。
    chain_engines().lock().unwrap().clear();
}

fn chain_engine_key(cfg: &NodeConfig) -> String {
    // 完整配置（含嵌套 underlying 与全部字段）哈希：
    // 任一实质差异都不串用引擎；私钥只进哈希不落键明文。
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(format!("{cfg:?}").as_bytes());
    let mut key = String::with_capacity(64);
    for byte in digest {
        key.push_str(&format!("{byte:02x}"));
    }
    key
}

fn chain_engine(cfg: &NodeConfig) -> Result<Arc<ChainEngine>, String> {
    let key = chain_engine_key(cfg);
    let mut engines = chain_engines().lock().unwrap();
    // 顺带回收：引擎任务已退出或空闲且无路由的条目
    // （drop 命令通道使引擎任务结束，不常驻唤醒）。
    engines.retain(|_, engine| {
        !engine.tx.is_closed()
            && !(engine.routes.lock().unwrap().is_empty()
                && engine.last_used.lock().unwrap().elapsed()
                    > CHAIN_ENGINE_IDLE)
    });
    if let Some(engine) = engines.get(&key) {
        engine.touch();
        return Ok(engine.clone());
    }
    if engines.len() >= MAX_CHAIN_ENGINES {
        return Err(format!(
            "WARP 前置引擎数达上限 {MAX_CHAIN_ENGINES}（不同 WARP 配置过多）"
        ));
    }
    let routes: Arc<std::sync::Mutex<HashMap<u64, ChainRoute>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let sink_routes = routes.clone();
    let sink: EventSink = Arc::new(move |conn_id, event| {
        if conn_id == 0 {
            // 引擎级事件（丢包计数等）：链式路径无日志
            // 出口，连接级失败另行上报，此处忽略。
            return;
        }
        let route = {
            let guard = sink_routes.lock().unwrap();
            guard.get(&conn_id).map(|route| ChainRoute {
                tcp_tx: route.tcp_tx.clone(),
                udp_tx: route.udp_tx.clone(),
                udp_dest: route.udp_dest,
                udp_sessions: route.udp_sessions.clone(),
                udp_status: route.udp_status.clone(),
                overflow: route.overflow.clone(),
                write_state: route.write_state.clone(),
            })
        };
        let Some(route) = route else { return };
        let terminal = matches!(event, Event::Closed | Event::Error(_));
        match event {
            Event::Writable => {
                if let Some(state) = &route.write_state {
                    state
                        .inflight
                        .store(0, std::sync::atomic::Ordering::SeqCst);
                    state.notify.notify_waiters();
                }
            }
            Event::UdpData(data) => {
                if let (Some(tx), Some(dest)) =
                    (&route.udp_tx, route.udp_dest)
                {
                    // UDP 语义：回程队列满丢弃单包。
                    let _ = tx.try_send((dest, data));
                }
            }
            Event::Connected if route.udp_tx.is_some() => {
                if let Some(status) = &route.udp_status {
                    if let Some(tx) = status.lock().unwrap().take() {
                        let _ = tx.send(Ok(()));
                    }
                }
            }
            Event::Error(reason) if route.udp_tx.is_some() => {
                if let Some(status) = &route.udp_status {
                    if let Some(tx) = status.lock().unwrap().take() {
                        let _ = tx.send(Err(reason));
                    }
                }
            }
            event => {
                if let Some(tx) = &route.tcp_tx {
                    if tx.try_send(event).is_err() {
                        // 慢消费者积压超限：标记溢出并摘
                        // 路由，读半部排空后以明确错误
                        // 结束（不静默截断冒充 EOF）。
                        route.overflow.store(
                            true,
                            std::sync::atomic::Ordering::SeqCst,
                        );
                        sink_routes.lock().unwrap().remove(&conn_id);
                        return;
                    }
                }
            }
        }
        if terminal {
            sink_routes.lock().unwrap().remove(&conn_id);
            if let (Some(sessions), Some(dest)) =
                (&route.udp_sessions, route.udp_dest)
            {
                let mut sessions = sessions.lock().unwrap();
                if sessions
                    .get(&dest)
                    .is_some_and(|(id, _)| *id == conn_id)
                {
                    sessions.remove(&dest);
                }
            }
        }
    });
    #[cfg(test)]
    let factory = CHAIN_TEST_FACTORY.lock().unwrap().clone();
    #[cfg(not(test))]
    let factory: Option<SocketFactory> = None;
    let engine = WarpEngine::new(cfg.clone(), sink, factory)
        .map_err(|e| format!("WARP 前置配置无效：{e}"))?;
    let (tx, rx) = mpsc::channel::<WgCmd>(256);
    tokio::spawn(engine.run(rx));
    let shared = Arc::new(ChainEngine {
        tx,
        routes,
        next_id: std::sync::atomic::AtomicU64::new(1),
        last_used: std::sync::Mutex::new(Instant::now()),
    });
    engines.insert(key, shared.clone());
    Ok(shared)
}

/// 链式 TCP 连接的共享状态：两半部都 drop 后摘路由
/// 并取消引擎内连接（半关闭只关写方向不走此处）。
struct ChainConnShared {
    engine: Arc<ChainEngine>,
    conn_id: u64,
    write_state: Arc<ChainWriteState>,
}

impl Drop for ChainConnShared {
    fn drop(&mut self) {
        self.engine.routes.lock().unwrap().remove(&self.conn_id);
        let _ = self.engine.tx.try_send(WgCmd::TcpCancel {
            conn_id: self.conn_id,
        });
        self.engine.touch();
    }
}

struct ChainReadHalf {
    rx: mpsc::Receiver<Event>,
    initial: VecDeque<Bytes>,
    overflow: Arc<std::sync::atomic::AtomicBool>,
    finished: bool,
    _shared: Arc<ChainConnShared>,
}

impl crate::chain::ChunkReadHalf for ChainReadHalf {
    fn read_chunk(
        &mut self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Option<Bytes>, String>,
                > + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            if let Some(data) = self.initial.pop_front() {
                return Ok(Some(data));
            }
            if self.finished {
                return Ok(None);
            }
            loop {
                match self.rx.recv().await {
                    Some(Event::Data(data)) => {
                        if !data.is_empty() {
                            return Ok(Some(data));
                        }
                    }
                    Some(Event::Closed) => {
                        self.finished = true;
                        return Ok(None);
                    }
                    Some(Event::Error(reason)) => {
                        self.finished = true;
                        return Err(format!(
                            "underlying-proxy 前置 WARP 连接失败：{reason}"
                        ));
                    }
                    Some(_) => continue,
                    None => {
                        self.finished = true;
                        if self
                            .overflow
                            .load(std::sync::atomic::Ordering::SeqCst)
                        {
                            return Err(
                                "underlying-proxy 前置 WARP 接收队列满（上层消费过慢），连接已终止"
                                    .into(),
                            );
                        }
                        return Ok(None);
                    }
                }
            }
        })
    }
}

struct ChainWriteHalf {
    shared: Arc<ChainConnShared>,
    closed: bool,
}

impl crate::chain::ChunkWriteHalf for ChainWriteHalf {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<(), String>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if self.closed {
                return Err(
                    "underlying-proxy 前置 WARP 写方向已关闭".into(),
                );
            }
            for chunk in data.chunks(CHAIN_WRITE_CHUNK) {
                // 写窗口背压：等 Writable 清零在途计数。
                // 先登记 notified 再复查，避免错过唤醒。
                loop {
                    let inflight = self
                        .shared
                        .write_state
                        .inflight
                        .load(std::sync::atomic::Ordering::SeqCst);
                    if inflight < CHAIN_WRITE_WINDOW {
                        break;
                    }
                    let notified =
                        self.shared.write_state.notify.notified();
                    tokio::pin!(notified);
                    let _ = notified.as_mut().enable();
                    if self
                        .shared
                        .write_state
                        .inflight
                        .load(std::sync::atomic::Ordering::SeqCst)
                        < CHAIN_WRITE_WINDOW
                    {
                        break;
                    }
                    tokio::time::timeout(IO_TIMEOUT, notified)
                        .await
                        .map_err(|_| {
                            "underlying-proxy 前置 WARP 发送超时（对端窗口长期关闭或隧道中断）"
                                .to_string()
                        })?;
                }
                self.shared
                    .write_state
                    .inflight
                    .fetch_add(
                        chunk.len(),
                        std::sync::atomic::Ordering::SeqCst,
                    );
                self.shared
                    .engine
                    .tx
                    .send(WgCmd::TcpData {
                        conn_id: self.shared.conn_id,
                        data: chunk.to_vec(),
                    })
                    .await
                    .map_err(|_| {
                        "underlying-proxy 前置 WARP 引擎已退出"
                            .to_string()
                    })?;
            }
            Ok(())
        })
    }

    fn close_write(
        &mut self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = ()> + Send + '_>,
    > {
        Box::pin(async move {
            if !self.closed {
                self.closed = true;
                let _ = self
                    .shared
                    .engine
                    .tx
                    .send(WgCmd::TcpCloseWrite {
                        conn_id: self.shared.conn_id,
                    })
                    .await;
            }
        })
    }
}

/// 经 WARP 前置建 TCP 连接到 target（underlying-proxy
/// 链式落地）。失败原因带「前置 WARP」前缀，Swift 侧
/// 据此判定上一跳失败并换组内下一成员重试。
pub(crate) async fn connect_tcp_stream(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<crate::chain::BoxStream, String> {
    if !cfg.is_warp() {
        return Err(
            "underlying-proxy 前置 masque 非 WARP 模式不走 WARP 链式"
                .into(),
        );
    }
    let engine = chain_engine(cfg)
        .map_err(|e| format!("underlying-proxy 前置 {e}"))?;
    let conn_id = engine.alloc_id();
    let (tx, mut rx) = mpsc::channel::<Event>(CHAIN_EVENT_QUEUE);
    let overflow = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let write_state = Arc::new(ChainWriteState {
        inflight: std::sync::atomic::AtomicUsize::new(0),
        notify: tokio::sync::Notify::new(),
    });
    engine.routes.lock().unwrap().insert(
        conn_id,
        ChainRoute {
            tcp_tx: Some(tx),
            udp_tx: None,
            udp_dest: None,
            udp_sessions: None,
            udp_status: None,
            overflow: overflow.clone(),
            write_state: Some(write_state.clone()),
        },
    );
    let shared = Arc::new(ChainConnShared {
        engine: engine.clone(),
        conn_id,
        write_state,
    });
    let cleanup = |shared: &Arc<ChainConnShared>| {
        shared.engine.routes.lock().unwrap().remove(&conn_id);
        let _ = shared
            .engine
            .tx
            .try_send(WgCmd::TcpCancel { conn_id });
    };
    if engine
        .tx
        .send(WgCmd::ConnectTcp {
            conn_id,
            target_host: target_host.to_string(),
            target_port,
        })
        .await
        .is_err()
    {
        cleanup(&shared);
        return Err("underlying-proxy 前置 WARP 引擎已退出".into());
    }
    // 等内层 TCP Established（隧道拨号 + SYN 全程）：
    // 超时/错误在此同步上报，组换成员重试才有依据。
    let mut initial: VecDeque<Bytes> = VecDeque::new();
    let deadline = tokio::time::Instant::now() + IO_TIMEOUT;
    loop {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(Event::Connected)) => break,
            Ok(Some(Event::Data(data))) => initial.push_back(data),
            Ok(Some(Event::Error(reason))) => {
                cleanup(&shared);
                return Err(format!(
                    "underlying-proxy 前置 WARP 建连失败：{reason}"
                ));
            }
            Ok(Some(Event::Closed)) | Ok(None) => {
                cleanup(&shared);
                return Err(
                    "underlying-proxy 前置 WARP 建连前连接关闭".into(),
                );
            }
            Ok(Some(_)) => continue,
            Err(_) => {
                cleanup(&shared);
                return Err(
                    "underlying-proxy 前置 WARP 建连超时（检查 WARP endpoint 与目标可达性）"
                        .into(),
                );
            }
        }
    }
    engine.touch();
    let read_half = ChainReadHalf {
        rx,
        initial,
        overflow,
        finished: false,
        _shared: shared.clone(),
    };
    let write_half = ChainWriteHalf {
        shared,
        closed: false,
    };
    Ok(Box::pin(crate::chain::StreamAdapter::new(
        read_half, write_half,
    )))
}

/// WARP 前置的 UDP 中继 socket（QUIC/WG 主节点数据报）：
/// 按目的地址在共享引擎内开内层 UDP 会话，quinn 侧
/// try_send/poll_recv 与 chain 的 RelayUdpSocket 同形。
struct WarpUdpRelaySocket {
    engine: Arc<ChainEngine>,
    local: SocketAddr,
    inbound_tx: mpsc::Sender<(SocketAddr, Bytes)>,
    inbound: std::sync::Mutex<mpsc::Receiver<(SocketAddr, Bytes)>>,
    sessions:
        Arc<std::sync::Mutex<HashMap<SocketAddr, (u64, Instant)>>>,
}

impl std::fmt::Debug for WarpUdpRelaySocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarpUdpRelaySocket")
            .field("local", &self.local)
            .finish()
    }
}

impl WarpUdpRelaySocket {
    /// 取或建目的会话（同步：命令通道 try_send，数据报
    /// 在隧道建立前由引擎有界排队）。返回 conn_id。
    fn session_for(
        &self,
        dest: SocketAddr,
        status: Option<
            Arc<
                std::sync::Mutex<
                    Option<
                        tokio::sync::oneshot::Sender<
                            Result<(), String>,
                        >,
                    >,
                >,
            >,
        >,
    ) -> Result<u64, String> {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some((conn_id, last_used)) = sessions.get_mut(&dest) {
            *last_used = Instant::now();
            return Ok(*conn_id);
        }
        if sessions.len() >= MAX_CHAIN_UDP_DESTS {
            // 淘汰最久未用目的会话（port-hopping 旧端口）。
            if let Some((old_dest, (old_id, _))) = sessions
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(dest, value)| (*dest, *value))
            {
                sessions.remove(&old_dest);
                self.engine.routes.lock().unwrap().remove(&old_id);
                let _ = self
                    .engine
                    .tx
                    .try_send(WgCmd::UdpCancel { conn_id: old_id });
            }
        }
        let conn_id = self.engine.alloc_id();
        self.engine.routes.lock().unwrap().insert(
            conn_id,
            ChainRoute {
                tcp_tx: None,
                udp_tx: Some(self.inbound_tx.clone()),
                udp_dest: Some(dest),
                udp_sessions: Some(self.sessions.clone()),
                udp_status: status,
                overflow: Arc::new(
                    std::sync::atomic::AtomicBool::new(false),
                ),
                write_state: None,
            },
        );
        if self
            .engine
            .tx
            .try_send(WgCmd::OpenUdp {
                conn_id,
                target_host: dest.ip().to_string(),
                target_port: dest.port(),
            })
            .is_err()
        {
            self.engine.routes.lock().unwrap().remove(&conn_id);
            return Err("underlying-proxy 前置 WARP 引擎已退出".into());
        }
        sessions.insert(dest, (conn_id, Instant::now()));
        self.engine.touch();
        Ok(conn_id)
    }
}

impl Drop for WarpUdpRelaySocket {
    fn drop(&mut self) {
        let sessions: Vec<(SocketAddr, (u64, Instant))> =
            self.sessions.lock().unwrap().drain().collect();
        for (_, (conn_id, _)) in sessions {
            self.engine.routes.lock().unwrap().remove(&conn_id);
            let _ = self
                .engine
                .tx
                .try_send(WgCmd::UdpCancel { conn_id });
        }
        self.engine.touch();
    }
}

#[derive(Debug)]
struct WarpUdpPoller;
impl quinn::UdpPoller for WarpUdpPoller {
    fn poll_writable(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl quinn::AsyncUdpSocket for WarpUdpRelaySocket {
    fn create_io_poller(
        self: Arc<Self>,
    ) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(WarpUdpPoller)
    }

    fn try_send(
        &self,
        transmit: &quinn::udp::Transmit,
    ) -> std::io::Result<()> {
        let conn_id = self
            .session_for(transmit.destination, None)
            .map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::Other, e)
            })?;
        let segment = transmit
            .segment_size
            .unwrap_or(transmit.contents.len());
        for chunk in transmit.contents.chunks(segment.max(1)) {
            self.engine
                .tx
                .try_send(WgCmd::UdpData {
                    conn_id,
                    data: chunk.to_vec(),
                })
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "underlying-proxy 前置 WARP UDP 队列满/已关闭",
                    )
                })?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut rx = self.inbound.lock().unwrap();
        match rx.poll_recv(cx) {
            std::task::Poll::Ready(Some((addr, data))) => {
                let n = data.len().min(bufs[0].len());
                bufs[0][..n].copy_from_slice(&data[..n]);
                meta[0] = quinn::udp::RecvMeta {
                    addr,
                    len: n,
                    stride: n,
                    ecn: None,
                    dst_ip: None,
                };
                std::task::Poll::Ready(Ok(1))
            }
            std::task::Poll::Ready(None) => {
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "underlying-proxy 前置 WARP UDP 中继已关闭",
                )))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local)
    }
}

/// 经 WARP 前置打开 UDP 中继 socket。首个目的会话等
/// 隧道建立结果同步上报失败（组换成员/主节点报错有
/// 依据），后续新目的（port-hopping）异步建立、数据报
/// 由引擎排队。
pub(crate) async fn open_udp_relay_socket(
    cfg: &NodeConfig,
    target: SocketAddr,
) -> Result<Arc<dyn quinn::AsyncUdpSocket>, String> {
    if !cfg.is_warp() {
        return Err(
            "underlying-proxy 前置 masque 非 WARP 模式无 UDP 中继面"
                .into(),
        );
    }
    let engine = chain_engine(cfg)
        .map_err(|e| format!("underlying-proxy 前置 {e}"))?;
    let (inbound_tx, inbound_rx) =
        mpsc::channel::<(SocketAddr, Bytes)>(CHAIN_UDP_QUEUE);
    let local: SocketAddr = if target.is_ipv6() {
        "[::1]:49152".parse().unwrap()
    } else {
        "127.0.0.1:49152".parse().unwrap()
    };
    let socket = Arc::new(WarpUdpRelaySocket {
        engine,
        local,
        inbound_tx,
        inbound: std::sync::Mutex::new(inbound_rx),
        sessions: Arc::new(std::sync::Mutex::new(HashMap::new())),
    });
    let (status_tx, status_rx) =
        tokio::sync::oneshot::channel::<Result<(), String>>();
    let status = Arc::new(std::sync::Mutex::new(Some(status_tx)));
    socket
        .session_for(target, Some(status))
        .map_err(|e| format!("underlying-proxy 前置 WARP UDP 中继失败：{e}"))?;
    match tokio::time::timeout(IO_TIMEOUT, status_rx).await {
        Ok(Ok(Ok(()))) => Ok(socket),
        Ok(Ok(Err(reason))) => Err(format!(
            "underlying-proxy 前置 WARP UDP 中继建立失败：{reason}"
        )),
        Ok(Err(_)) => Err(
            "underlying-proxy 前置 WARP UDP 中继建立失败：引擎已退出"
                .into(),
        ),
        Err(_) => Err(
            "underlying-proxy 前置 WARP UDP 中继建立超时（检查 WARP endpoint）"
                .into(),
        ),
    }
}


// MARK: - 测试（测试密钥现场生成，不含真实 WARP 私钥）

#[cfg(test)]
mod tests {
    use super::*;

    /// 现场生成 P-256 测试密钥，返回 (PKCS8 DER, base64)。
    fn generate_test_key() -> (Vec<u8>, String) {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &rng,
        )
        .unwrap();
        let der = pkcs8.as_ref().to_vec();
        let b64 = crate::snell::base64_encode(&der);
        (der, b64)
    }

    fn sec1_from_pkcs8(pkcs8_der: &[u8]) -> Vec<u8> {
        let mut outer = DerReader::new(pkcs8_der);
        let body = outer.expect(0x30).unwrap();
        let mut reader = DerReader::new(body);
        reader.expect(0x02).unwrap();
        reader.expect(0x30).unwrap();
        reader.expect(0x04).unwrap().to_vec()
    }

    #[test]
    fn private_key_pkcs8_sec1_pem_parse() {
        let (pkcs8_der, pkcs8_b64) = generate_test_key();
        let from_pkcs8 = parse_private_key(&pkcs8_b64).unwrap();

        let sec1_der = sec1_from_pkcs8(&pkcs8_der);
        let sec1_b64 = crate::snell::base64_encode(&sec1_der);
        let from_sec1 = parse_private_key(&sec1_b64).unwrap();
        assert_eq!(from_pkcs8.public_point, from_sec1.public_point);

        let pem = format!(
            "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n",
            sec1_b64
        );
        let from_pem = parse_private_key(&pem).unwrap();
        assert_eq!(from_pkcs8.public_point, from_pem.public_point);

        let pem8 = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            pkcs8_b64
        );
        assert_eq!(
            parse_private_key(&pem8).unwrap().public_point,
            from_pkcs8.public_point
        );
    }

    #[test]
    fn private_key_without_public_derives_point() {
        let (pkcs8_der, _) = generate_test_key();
        let sec1_der = sec1_from_pkcs8(&pkcs8_der);
        let (scalar, public) = parse_sec1(&sec1_der).unwrap();
        let expected = public.expect("ring 生成的 SEC1 含公钥");
        // 剥掉 [1] 公钥，只留 SEQ{1, OCTET 标量}。
        let mut body = der_integer(&[1]);
        body.extend_from_slice(&der_tlv(0x04, &scalar));
        let bare_sec1 = der_tlv(0x30, &body);
        let parsed = parse_private_key(
            &crate::snell::base64_encode(&bare_sec1),
        )
        .unwrap();
        assert_eq!(parsed.public_point, expected);
        // 标量 1 -> 基点 G。
        let mut one = [0u8; 32];
        one[31] = 1;
        let g = p256_public_from_scalar(&one);
        assert_eq!(&g[1..33], &fe_to_be(&P256_GX));
        assert_eq!(&g[33..65], &fe_to_be(&P256_GY));
        assert!(p256_point_on_curve(&g));
    }

    #[test]
    fn private_key_rejects_garbage_and_wrong_curve() {
        assert!(parse_private_key("not-base64!!!").is_err());
        assert!(parse_private_key(
            &crate::snell::base64_encode(b"hello world hello")
        )
        .is_err());
        // 标量 0 拒绝。
        let mut body = der_integer(&[1]);
        body.extend_from_slice(&der_tlv(0x04, &[0u8; 32]));
        let zero = der_tlv(0x30, &body);
        assert!(parse_private_key(
            &crate::snell::base64_encode(&zero)
        )
        .is_err());
    }

    #[test]
    fn self_signed_cert_structure_and_signature() {
        let (_, b64) = generate_test_key();
        let key = parse_private_key(&b64).unwrap();
        let now = 1_700_000_000i64;
        let cert = build_self_signed_cert(&key, now).unwrap();
        // SPKI 与设备公钥一致。
        assert_eq!(
            extract_spki_from_cert(&cert).unwrap(),
            build_spki(&key.public_point).as_slice()
        );
        // 签名可由公钥验通（ring ASN.1 形态）。
        let mut outer = DerReader::new(&cert);
        let body = outer.expect(0x30).unwrap();
        let mut reader = DerReader::new(body);
        let (_tag, _tbs_body, tbs_full) = reader.read_tlv().unwrap();
        let tbs_full = tbs_full.to_vec();
        reader.expect(0x30).unwrap(); // signature alg
        let sig_bits = reader.expect(0x03).unwrap();
        assert_eq!(sig_bits[0], 0);
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_ASN1,
            &key.public_point[..],
        )
        .verify(&tbs_full, &sig_bits[1..])
        .unwrap();
        // 有效期覆盖 now：UTCTime 文本出现在证书内
        // （now-1天 = 2023-11-13，now+10年含 2033）。
        let text = String::from_utf8_lossy(&cert);
        assert!(text.contains("231113"), "notBefore: {text:?}");
        assert!(text.contains("33"), "notAfter year");
    }

    #[test]
    fn civil_time_conversion() {
        // 1700000000 = 2023-11-14 22:13:20 UTC。
        assert_eq!(
            civil_from_unix(1_700_000_000),
            (2023, 11, 14, 22, 13, 20)
        );
        assert_eq!(civil_from_unix(0), (1970, 1, 1, 0, 0, 0));
    }

    #[test]
    fn spki_pin_match_and_mismatch() {
        let (_, b64_a) = generate_test_key();
        let (_, b64_b) = generate_test_key();
        let key_a = parse_private_key(&b64_a).unwrap();
        let key_b = parse_private_key(&b64_b).unwrap();
        let cert_a =
            build_self_signed_cert(&key_a, 1_700_000_000).unwrap();
        let spki_a = build_spki(&key_a.public_point);
        let spki_b = build_spki(&key_b.public_point);
        assert!(spki_pin_matches(&cert_a, &spki_a));
        assert!(!spki_pin_matches(&cert_a, &spki_b));
        assert!(!spki_pin_matches(b"garbage", &spki_a));
        // endpoint-public-key 解析：base64 SPKI 往返。
        let parsed = parse_endpoint_pub_key(
            &crate::snell::base64_encode(&spki_a),
        )
        .unwrap();
        assert_eq!(parsed, spki_a);
        assert!(parse_endpoint_pub_key("AAAA").is_err());
        assert!(parse_endpoint_pub_key("!!!").is_err());
    }

    #[test]
    fn datagram_codec_roundtrip() {
        let packet = [0x45u8, 0, 0, 20, 1, 2, 3, 4];
        for quarter in [0u64, 1, 63, 64, 16383, 16384, 1_000_000] {
            let encoded = encode_datagram(quarter, &packet);
            let (q, context, body) = decode_datagram(&encoded).unwrap();
            assert_eq!(q, quarter);
            assert_eq!(context, 0);
            assert_eq!(body, &packet);
        }
        assert!(decode_datagram(&[]).is_none());
        assert!(decode_datagram(&[0x40]).is_none());
    }

    #[test]
    fn capsule_parser_split_and_types() {
        // ADDRESS_ASSIGN: req 0, v4 172.16.0.2/32 + v6 fd01::1/128
        let mut assign_body = vec![0u8, 4, 172, 16, 0, 2, 32, 1, 6];
        let mut v6 = [0u8; 16];
        v6[0] = 0xFD;
        v6[1] = 0x01;
        v6[15] = 1;
        assign_body.extend_from_slice(&v6);
        assign_body.push(128);
        let mut stream = Vec::new();
        encode_varint(capsule_type::ADDRESS_ASSIGN, &mut stream);
        encode_varint(assign_body.len() as u64, &mut stream);
        stream.extend_from_slice(&assign_body);
        // DATAGRAM capsule: context 0 + IP 包
        let ip_packet = [0x60u8, 0, 0, 0];
        encode_varint(capsule_type::DATAGRAM, &mut stream);
        encode_varint((ip_packet.len() + 1) as u64, &mut stream);
        encode_varint(0, &mut stream);
        stream.extend_from_slice(&ip_packet);
        // 未知 capsule type 0x21
        encode_varint(0x21, &mut stream);
        encode_varint(3, &mut stream);
        stream.extend_from_slice(b"abc");

        // 逐字节喂入，增量解析结果一致。
        let mut parser = CapsuleParser::new();
        let mut capsules = Vec::new();
        for byte in &stream {
            capsules.extend(parser.feed(&[*byte]).unwrap());
        }
        assert_eq!(capsules.len(), 3);
        assert_eq!(capsules[0].0, capsule_type::ADDRESS_ASSIGN);
        let assigned = parse_address_assign(&capsules[0].1);
        assert_eq!(assigned.len(), 2);
        assert_eq!(
            assigned[0],
            (0, IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)), 32)
        );
        assert_eq!(assigned[1].2, 128);
        assert!(assigned[1].1.is_ipv6());
        assert_eq!(capsules[1].0, capsule_type::DATAGRAM);
        assert_eq!(capsules[2].0, 0x21);

        // 超大 capsule 长度明确报错。
        let mut parser = CapsuleParser::new();
        let mut evil = Vec::new();
        encode_varint(0x01, &mut evil);
        encode_varint(MAX_CAPSULE_LEN + 1, &mut evil);
        assert!(parser.feed(&evil).is_err());
    }

    #[test]
    fn settings_payload_parse() {
        let mut payload = Vec::new();
        for (id, value) in [(0x08u64, 1u64), (0x33, 1), (0x06, 65536)]
        {
            encode_varint(id, &mut payload);
            encode_varint(value, &mut payload);
        }
        assert_eq!(
            parse_settings_payload(&payload),
            vec![(0x08, 1), (0x33, 1), (0x06, 65536)]
        );
        assert!(parse_settings_payload(&[0x40]).is_empty());
    }

    fn warp_cfg_json(private_b64: &str, endpoint_b64: &str) -> String {
        format!(
            r#"{{"protocol":"masque","host":"162.159.198.1","port":0,
            "masque_mode":"warp","private_key":"{private_b64}",
            "endpoint_pub_key":"{endpoint_b64}",
            "self_ip":"172.16.0.2","self_ip_v6":"fd01:5ca1:ab1e::1"}}"#
        )
    }

    #[test]
    fn config_validation_warp() {
        let (_, private_b64) = generate_test_key();
        let (_, endpoint_key_b64) = generate_test_key();
        let endpoint_key = parse_private_key(&endpoint_key_b64).unwrap();
        let endpoint_b64 = crate::snell::base64_encode(
            &build_spki(&endpoint_key.public_point),
        );
        // 合法配置：port 0 缺省 443。
        let cfg = NodeConfig::parse(&warp_cfg_json(
            &private_b64,
            &endpoint_b64,
        ))
        .unwrap();
        assert!(cfg.is_warp());
        assert_eq!(effective_port(&cfg), 443);
        assert_eq!(effective_mtu(&cfg), 1280);
        assert_eq!(effective_sni(&cfg), DEFAULT_SNI);

        // 缺 private-key / endpoint-public-key / self-ip。
        let err = NodeConfig::parse(&warp_cfg_json("", &endpoint_b64))
            .unwrap_err();
        assert!(err.contains("private-key"), "{err}");
        let err = NodeConfig::parse(&warp_cfg_json(&private_b64, ""))
            .unwrap_err();
        assert!(err.contains("endpoint-public-key"), "{err}");
        let err = NodeConfig::parse(&warp_cfg_json(
            &private_b64,
            "AAAA",
        ))
        .unwrap_err();
        assert!(err.contains("endpoint-public-key"), "{err}");

        let mut cfg = NodeConfig::parse(&warp_cfg_json(
            &private_b64,
            &endpoint_b64,
        ))
        .unwrap();
        cfg.self_ip.clear();
        cfg.self_ip_v6.clear();
        assert!(cfg.validate().unwrap_err().contains("self-ip"));
        cfg.self_ip = "999.1.1.1".into();
        assert!(cfg.validate().is_err());
        cfg.self_ip = "172.16.0.2".into();
        cfg.mtu = 9000;
        assert!(cfg.validate().unwrap_err().contains("mtu"));
        cfg.mtu = 0;
        cfg.sni = "off".into();
        assert!(cfg.validate().unwrap_err().contains("sni=off"));
        cfg.sni.clear();
        cfg.username = "u".into();
        assert!(cfg.validate().is_err());
        cfg.username.clear();
        cfg.validate().unwrap();

        // 未知 mode / 通用 masque 带 endpoint key /
        // 非 masque 带 mode。
        let mut cfg = cfg.clone();
        cfg.masque_mode = "bogus".into();
        assert!(cfg.validate().unwrap_err().contains("mode=bogus"));
        cfg.masque_mode.clear();
        cfg.port = 443;
        assert!(cfg
            .validate()
            .unwrap_err()
            .contains("endpoint-public-key"));
        cfg.endpoint_pub_key.clear();
        cfg.validate().unwrap(); // 通用 masque 仍合法
        cfg.protocol = crate::config::ProtocolKind::Trojan;
        cfg.password = "x".into();
        cfg.masque_mode = "warp".into();
        assert!(cfg.validate().is_err());
    }

    // MARK: 全引擎回环（内存 UDP 假 WARP 服务端）

    #[derive(Default)]
    struct Hub {
        sockets: std::sync::Mutex<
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
                inbox: std::sync::Mutex::new(VecDeque::new()),
                waker: std::sync::Mutex::new(None),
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
        inbox: std::sync::Mutex<VecDeque<(Vec<u8>, SocketAddr)>>,
        waker: std::sync::Mutex<Option<std::task::Waker>>,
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
                if let Some(waker) =
                    peer.waker.lock().unwrap().take()
                {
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

    #[derive(Debug)]
    struct CaptureClientVerifier {
        captured: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    }

    impl rustls::server::danger::ClientCertVerifier
        for CaptureClientVerifier
    {
        fn verify_client_cert(
            &self,
            end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<
            rustls::server::danger::ClientCertVerified,
            rustls::Error,
        > {
            *self.captured.lock().unwrap() =
                Some(end_entity.as_ref().to_vec());
            Ok(rustls::server::danger::ClientCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<
            rustls::client::danger::HandshakeSignatureValid,
            rustls::Error,
        > {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<
            rustls::client::danger::HandshakeSignatureValid,
            rustls::Error,
        > {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(
            &self,
        ) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
        }

        fn root_hint_subjects(
            &self,
        ) -> &[rustls::DistinguishedName] {
            &[]
        }
    }

    fn ip_checksum(header: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut chunks = header.chunks_exact(2);
        for chunk in &mut chunks {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// 假 WARP 服务端：mTLS + SETTINGS + 扩展 CONNECT
    /// 校验 + ADDRESS_ASSIGN capsule + datagram 内层
    /// TCP 回显（WgStack 服务端）/ UDP 回显（手工换向）。
    async fn run_fake_warp_server(
        conn: quinn::Connection,
        seen_headers: Arc<std::sync::Mutex<Vec<(String, String)>>>,
        accept_count: Arc<std::sync::atomic::AtomicUsize>,
    ) {
        accept_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // 服务端控制流 SETTINGS。
        if let Ok(mut control) = conn.open_uni().await {
            let mut payload = Vec::new();
            for (id, value) in [(0x08u64, 1u64), (0x33, 1)] {
                encode_varint(id, &mut payload);
                encode_varint(value, &mut payload);
            }
            let mut data = vec![0x00];
            encode_varint(0x04, &mut data);
            encode_varint(payload.len() as u64, &mut data);
            data.extend_from_slice(&payload);
            let _ = control.write_all(&data).await;
            // 保活控制流发送半部。
            tokio::spawn(async move {
                let _control = control;
                std::future::pending::<()>().await;
            });
        }
        {
            let conn2 = conn.clone();
            tokio::spawn(async move {
                while let Ok(mut recv) = conn2.accept_uni().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        loop {
                            match recv.read(&mut buf).await {
                                Ok(Some(_)) => continue,
                                _ => break,
                            }
                        }
                    });
                }
            });
        }
        let Ok((mut send, recv)) = conn.accept_bi().await else {
            return;
        };
        let mut recv = RawH3Recv::new(recv);
        let Ok(headers) = recv.read_response_headers().await else {
            return;
        };
        *seen_headers.lock().unwrap() = headers;
        // 响应 HEADERS :status 200 + ADDRESS_ASSIGN capsule。
        let block =
            crate::masque::qpack_encode_headers(&[(":status", "200")]);
        let mut frame = Vec::new();
        encode_varint(0x01, &mut frame);
        encode_varint(block.len() as u64, &mut frame);
        frame.extend_from_slice(&block);
        let assign_body = [0u8, 4, 172, 16, 0, 2, 32];
        let mut capsule = Vec::new();
        encode_varint(capsule_type::ADDRESS_ASSIGN, &mut capsule);
        encode_varint(assign_body.len() as u64, &mut capsule);
        capsule.extend_from_slice(&assign_body);
        frame.extend_from_slice(&crate::masque::h3_data_frame(&capsule));
        if send.write_all(&frame).await.is_err() {
            return;
        }
        tokio::spawn(async move {
            let _send = send;
            let _recv = recv;
            std::future::pending::<()>().await;
        });

        let mut stack = WgStack::new(
            Some(Ipv4Addr::new(172, 16, 0, 1)),
            None,
            1280,
        );
        stack.listen_tcp(80).unwrap();
        let mut quarter = 0u64;
        let mut ticker =
            tokio::time::interval(Duration::from_millis(20));
        loop {
            tokio::select! {
                datagram = conn.read_datagram() => {
                    let Ok(data) = datagram else { return };
                    let Some((q, context, packet)) =
                        decode_datagram(&data)
                    else { continue };
                    assert_eq!(context, 0);
                    quarter = q;
                    // UDP 回显手工换向，其余喂服务端栈。
                    if packet.len() >= 28
                        && packet[0] >> 4 == 4
                        && packet[9] == 17
                    {
                        let ihl = ((packet[0] & 0x0F) as usize) * 4;
                        let mut reply = packet.to_vec();
                        reply[12..16].copy_from_slice(&packet[16..20]);
                        reply[16..20].copy_from_slice(&packet[12..16]);
                        reply[ihl..ihl + 2]
                            .copy_from_slice(&packet[ihl + 2..ihl + 4]);
                        reply[ihl + 2..ihl + 4]
                            .copy_from_slice(&packet[ihl..ihl + 2]);
                        reply[ihl + 6] = 0;
                        reply[ihl + 7] = 0; // UDP checksum 0
                        reply[10] = 0;
                        reply[11] = 0;
                        let checksum = ip_checksum(&reply[..ihl]);
                        reply[10..12]
                            .copy_from_slice(&checksum.to_be_bytes());
                        let _ = conn.send_datagram(Bytes::from(
                            encode_datagram(quarter, &reply),
                        ));
                    } else {
                        stack.input_packet(packet.to_vec());
                    }
                }
                _ = ticker.tick() => {
                    let (packets, events) = stack.poll();
                    for packet in packets {
                        let _ = conn.send_datagram(Bytes::from(
                            encode_datagram(quarter, &packet),
                        ));
                    }
                    for event in events {
                        if let StackEvent::TcpData { id, data } =
                            event
                        {
                            stack.send_tcp(id, &data);
                        }
                    }
                }
            }
        }
    }

    async fn wait_event(
        events: &Arc<std::sync::Mutex<Vec<(u64, Event)>>>,
        conn_id: u64,
        what: &str,
        matches: impl Fn(&Event) -> bool,
    ) -> Event {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            {
                let guard = events.lock().unwrap();
                if let Some((_, event)) = guard
                    .iter()
                    .find(|(id, event)| *id == conn_id && matches(event))
                {
                    return event.clone();
                }
            }
            assert!(
                Instant::now() < deadline,
                "等待事件超时 conn={conn_id} {what}，已收: {:?}",
                events.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn warp_engine_loopback_fake_server() {
        let hub = Arc::new(Hub::default());
        // 服务端证书（rcgen P-256）+ 客户端证书捕获。
        let cert = rcgen::generate_simple_self_signed(vec![
            DEFAULT_SNI.to_string(),
        ])
        .unwrap();
        let server_cert_der = cert.cert.der().clone();
        let endpoint_spki =
            extract_spki_from_cert(server_cert_der.as_ref())
                .unwrap()
                .to_vec();
        let endpoint_b64 =
            crate::snell::base64_encode(&endpoint_spki);
        let captured = Arc::new(std::sync::Mutex::new(None));
        let mut server_tls = rustls::ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(Arc::new(CaptureClientVerifier {
            captured: captured.clone(),
        }))
        .with_single_cert(
            vec![server_cert_der],
            rustls::pki_types::PrivateKeyDer::Pkcs8(
                cert.key_pair.serialize_der().into(),
            ),
        )
        .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_tls =
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
                .unwrap();
        let mut server_config =
            quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(128 * 1024));
        transport.datagram_send_buffer_size(128 * 1024);
        transport.max_concurrent_bidi_streams(16u32.into());
        transport.max_concurrent_uni_streams(16u32.into());
        server_config.transport_config(Arc::new(transport));
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            hub.make_socket(8443),
            quinn::default_runtime().unwrap(),
        )
        .unwrap();
        let seen_headers =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let accept_count =
            Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let seen_headers = seen_headers.clone();
            let accept_count = accept_count.clone();
            tokio::spawn(async move {
                while let Some(connecting) = endpoint.accept().await {
                    let seen_headers = seen_headers.clone();
                    let accept_count = accept_count.clone();
                    tokio::spawn(async move {
                        if let Ok(conn) = connecting.await {
                            run_fake_warp_server(
                                conn,
                                seen_headers,
                                accept_count,
                            )
                            .await;
                        }
                    });
                }
            });
        }

        let (_, private_b64) = generate_test_key();
        let device_key = parse_private_key(&private_b64).unwrap();
        let cfg_json = format!(
            r#"{{"protocol":"masque","host":"127.0.0.1","port":8443,
            "masque_mode":"warp","private_key":"{private_b64}",
            "endpoint_pub_key":"{endpoint_b64}",
            "self_ip":"172.16.0.2"}}"#
        );
        let events: Arc<std::sync::Mutex<Vec<(u64, Event)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink_events = events.clone();
        let manager =
            crate::quic_client::Manager::new(Arc::new(
                move |conn_id, event| {
                    sink_events
                        .lock()
                        .unwrap()
                        .push((conn_id, event));
                },
            ))
            .unwrap();
        manager.set_socket_factory(hub.client_factory());

        // Probe 触发懒连接，隧道建立上报 Connected。
        manager.probe_handshake(1, &cfg_json).unwrap();
        wait_event(&events, 1, "probe connected", |e| {
            matches!(e, Event::Connected)
        })
        .await;

        // CONNECT 伪头断言。
        {
            let headers = seen_headers.lock().unwrap();
            let get = |name: &str| {
                headers
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v.clone())
            };
            assert_eq!(get(":method").as_deref(), Some("CONNECT"));
            assert_eq!(
                get(":protocol").as_deref(),
                Some("cf-connect-ip")
            );
            assert_eq!(
                get(":authority").as_deref(),
                Some("cloudflareaccess.com")
            );
            assert_eq!(get(":path").as_deref(), Some("/"));
            assert_eq!(get(":scheme").as_deref(), Some("https"));
        }
        // mTLS：服务端收到自签客户端证书，SPKI=设备公钥。
        {
            let captured = captured.lock().unwrap();
            let client_cert = captured
                .as_ref()
                .expect("服务端应收到客户端证书");
            assert_eq!(
                extract_spki_from_cert(client_cert).unwrap(),
                build_spki(&device_key.public_point).as_slice()
            );
        }

        // TCP 回显（经 CONNECT-IP datagram + 内层栈）。
        manager
            .connect_tcp(2, &cfg_json, "172.16.0.1", 80)
            .unwrap();
        wait_event(&events, 2, "tcp connected", |e| {
            matches!(e, Event::Connected)
        })
        .await;
        assert!(manager.send(2, b"hello warp".to_vec()).unwrap());
        let event = wait_event(&events, 2, "tcp echo", |e| {
            matches!(e, Event::Data(data) if data.as_ref() == b"hello warp")
        })
        .await;
        assert!(matches!(event, Event::Data(_)));
        manager.close_write(2);
        manager.cancel(2);

        // UDP 回显。
        manager
            .open_udp(3, &cfg_json, "172.16.0.1", 5353)
            .unwrap();
        wait_event(&events, 3, "udp connected", |e| {
            matches!(e, Event::Connected)
        })
        .await;
        manager.send_udp(3, b"dns-ish".to_vec()).unwrap();
        wait_event(&events, 3, "udp echo", |e| {
            matches!(e, Event::UdpData(data) if data.as_ref() == b"dns-ish")
        })
        .await;
        manager.cancel(3);

        // 全程只建一条 QUIC 连接（引擎共享）。
        assert_eq!(
            accept_count.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        // 错 pin：新引擎拨号失败，全部等待者收 Error。
        let (_, other_key_b64) = generate_test_key();
        let other_key = parse_private_key(&other_key_b64).unwrap();
        let wrong_b64 = crate::snell::base64_encode(
            &build_spki(&other_key.public_point),
        );
        let wrong_json = cfg_json.replace(&endpoint_b64, &wrong_b64);
        manager
            .connect_tcp(10, &wrong_json, "172.16.0.1", 80)
            .unwrap();
        manager
            .open_udp(11, &wrong_json, "172.16.0.1", 5353)
            .unwrap();
        manager.probe_handshake(12, &wrong_json).unwrap();
        for conn_id in [10, 11, 12] {
            let event = wait_event(&events, conn_id, "pin error", |e| {
                matches!(e, Event::Error(_))
            })
            .await;
            assert!(matches!(event, Event::Error(_)));
        }
    }

    /// WARP 作 underlying-proxy 前置：TCP 经 chain
    /// dial_tcp（主节点 underlying=WARP）回显、第二次
    /// 连接复用共享引擎（单 QUIC accept）、UDP 中继
    /// socket 回显、错 pin 失败原因带「前置 WARP」。
    #[tokio::test]
    async fn warp_as_underlying_proxy_tcp_and_udp_loopback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let hub = Arc::new(Hub::default());
        let cert = rcgen::generate_simple_self_signed(vec![
            DEFAULT_SNI.to_string(),
        ])
        .unwrap();
        let server_cert_der = cert.cert.der().clone();
        let endpoint_b64 = crate::snell::base64_encode(
            extract_spki_from_cert(server_cert_der.as_ref()).unwrap(),
        );
        let captured = Arc::new(std::sync::Mutex::new(None));
        let mut server_tls = rustls::ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(Arc::new(CaptureClientVerifier {
            captured,
        }))
        .with_single_cert(
            vec![server_cert_der],
            rustls::pki_types::PrivateKeyDer::Pkcs8(
                cert.key_pair.serialize_der().into(),
            ),
        )
        .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_tls =
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
                .unwrap();
        let mut server_config =
            quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(128 * 1024));
        transport.datagram_send_buffer_size(128 * 1024);
        transport.max_concurrent_bidi_streams(16u32.into());
        transport.max_concurrent_uni_streams(16u32.into());
        server_config.transport_config(Arc::new(transport));
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            hub.make_socket(8443),
            quinn::default_runtime().unwrap(),
        )
        .unwrap();
        let seen_headers = Arc::new(std::sync::Mutex::new(Vec::new()));
        let accept_count =
            Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let seen_headers = seen_headers.clone();
            let accept_count = accept_count.clone();
            tokio::spawn(async move {
                while let Some(connecting) = endpoint.accept().await {
                    let seen_headers = seen_headers.clone();
                    let accept_count = accept_count.clone();
                    tokio::spawn(async move {
                        if let Ok(conn) = connecting.await {
                            run_fake_warp_server(
                                conn,
                                seen_headers,
                                accept_count,
                            )
                            .await;
                        }
                    });
                }
            });
        }
        let (_, private_b64) = generate_test_key();
        let warp_json = format!(
            r#"{{"protocol":"masque","host":"127.0.0.1","port":8443,
            "masque_mode":"warp","private_key":"{private_b64}",
            "endpoint_pub_key":"{endpoint_b64}",
            "self_ip":"172.16.0.2"}}"#
        );
        set_chain_test_factory(Some(hub.client_factory()));

        // 主节点 underlying=WARP：chain dial_tcp 到
        // 内层 172.16.0.1:80 并回显两次。
        let main_json = format!(
            r#"{{"protocol":"ss","host":"172.16.0.1","port":80,
            "password":"x","ss_method":"aes-128-gcm",
            "underlying":{warp_json}}}"#
        );
        let main_cfg = NodeConfig::parse(&main_json).unwrap();
        for payload in [b"via warp 1".as_slice(), b"via warp 2".as_slice()] {
            let mut stream =
                crate::chain::dial_tcp(&main_cfg, "172.16.0.1", 80)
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
        assert_eq!(
            accept_count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "链式前置应共享一条 WARP QUIC 连接"
        );

        // UDP 中继 socket：try_send/poll_recv 回显。
        let warp_cfg = NodeConfig::parse(&warp_json).unwrap();
        let target: SocketAddr = "172.16.0.1:5353".parse().unwrap();
        let socket =
            crate::chain::open_udp_relay_socket(&warp_cfg, target)
                .await
                .unwrap();
        socket
            .try_send(&quinn::udp::Transmit {
                destination: target,
                ecn: None,
                contents: b"udp via warp",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        let mut buf = [0u8; 2048];
        let mut meta = [quinn::udp::RecvMeta::default()];
        let n = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let mut bufs = [std::io::IoSliceMut::new(&mut buf)];
                match socket.poll_recv(
                    &mut std::task::Context::from_waker(
                        futures::task::noop_waker_ref(),
                    ),
                    &mut bufs,
                    &mut meta,
                ) {
                    std::task::Poll::Ready(Ok(n)) => return n,
                    std::task::Poll::Ready(Err(e)) => panic!("{e}"),
                    std::task::Poll::Pending => {
                        tokio::time::sleep(Duration::from_millis(10))
                            .await;
                    }
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(&buf[..meta[0].len], b"udp via warp");
        drop(socket);

        // 错 pin：TCP 前置失败原因带「前置 WARP」
        // （Swift 据此换组内下一成员重试）。
        let (_, other_key_b64) = generate_test_key();
        let other_key = parse_private_key(&other_key_b64).unwrap();
        let wrong_b64 = crate::snell::base64_encode(
            &build_spki(&other_key.public_point),
        );
        let wrong_main = NodeConfig::parse(&format!(
            r#"{{"protocol":"ss","host":"172.16.0.1","port":80,
            "password":"x","ss_method":"aes-128-gcm",
            "underlying":{}}}"#,
            warp_json.replace(&endpoint_b64, &wrong_b64)
        ))
        .unwrap();
        let err = crate::chain::dial_tcp(&wrong_main, "172.16.0.1", 80)
            .await
            .err()
            .expect("错 pin 应失败");
        assert!(err.contains("前置"), "错误应带前置语义：{err}");
        set_chain_test_factory(None);
    }

    /// 配置校验：各主节点 underlying=WARP 放行、通用
    /// masque/hy2/shadowquic 作前置放行、
    /// 深嵌套超上限拒绝。
    #[test]
    fn warp_underlying_config_validation() {
        let (_, private_b64) = generate_test_key();
        let (_, other_b64) = generate_test_key();
        let other_key = parse_private_key(&other_b64).unwrap();
        let endpoint_b64 = crate::snell::base64_encode(
            &build_spki(&other_key.public_point),
        );
        let warp = format!(
            r#"{{"protocol":"masque","host":"162.159.198.2","port":443,
            "masque_mode":"warp","private_key":"{private_b64}",
            "endpoint_pub_key":"{endpoint_b64}",
            "self_ip":"172.16.0.2"}}"#
        );
        // TCP 主节点 + WARP 前置。
        for main in [
            format!(
                r#"{{"protocol":"ss","host":"example.com","port":8388,
                "password":"x","ss_method":"aes-128-gcm",
                "underlying":{warp}}}"#
            ),
            format!(
                r#"{{"protocol":"trojan","host":"example.com","port":443,
                "password":"x","underlying":{warp}}}"#
            ),
        ] {
            NodeConfig::parse(&main).unwrap();
        }
        // QUIC/WG 主节点 + WARP UDP 前置。
        for main in [
            format!(
                r#"{{"protocol":"hysteria2","host":"example.com",
                "port":443,"password":"x","underlying":{warp}}}"#
            ),
            format!(
                r#"{{"protocol":"tuic","host":"example.com","port":443,
                "uuid":"00000000-0000-4000-8000-000000000001",
                "password":"x","underlying":{warp}}}"#
            ),
            format!(
                r#"{{"protocol":"masque","host":"example.com","port":443,
                "underlying":{warp}}}"#
            ),
        ] {
            NodeConfig::parse(&main).unwrap();
        }
        // 通用 masque 作 QUIC 主节点 UDP 前置：放行
        // （CONNECT-UDP 中继，masque.rs 前置节）。
        let generic = r#"{"protocol":"masque","host":"example.com","port":443}"#;
        NodeConfig::parse(&format!(
            r#"{{"protocol":"hysteria2","host":"example.com","port":443,
            "password":"x","underlying":{generic}}}"#
        ))
        .unwrap();
        // hy2 作前置：放行（TCP 链式 + UDP 中继）。
        NodeConfig::parse(&format!(
            r#"{{"protocol":"ss","host":"example.com","port":8388,
            "password":"x","ss_method":"aes-128-gcm",
            "underlying":{{"protocol":"hysteria2","host":"example.com",
            "port":443,"password":"x"}}}}"#
        ))
        .unwrap();
        // shadowquic 作前置：放行（TCP 链式 + UDP
        // 中继，quic_client 前置面）。
        NodeConfig::parse(&format!(
            r#"{{"protocol":"ss","host":"example.com","port":8388,
            "password":"x","ss_method":"aes-128-gcm",
            "underlying":{{"protocol":"shadowquic","host":"example.com",
            "port":443,"username":"u","password":"x",
            "sni":"example.com"}}}}"#
        ))
        .unwrap();
        // 深嵌套超上限：direct 套 6 层。
        let mut nested = warp.clone();
        for _ in 0..6 {
            nested = format!(
                r#"{{"protocol":"direct","host":"example.com",
                "port":443,"underlying":{nested}}}"#
            );
        }
        let err = NodeConfig::parse(&nested).unwrap_err();
        assert!(err.contains("链过深"), "{err}");
    }
}
