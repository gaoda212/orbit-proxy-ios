//! Snell v4/v5/v6 客户端（clean-room 互操作实现）。
//!
//! 依据（公开资料，未复制 Surge 专有代码、未复制社区实现代码）：
//! - Surge 公开手册 Snell 页：配置行 `snell,host,port,psk=,
//!   version=`、reuse、obfs（v4/v5 仅 http）、obfs-host、
//!   obfs-uri、udp-port、v6 mode 与「v6 无 QUIC Proxy Mode」。
//! - 社区公开协议分析（OpenSnell protocol reference、mihomo
//!   transport/snell 的公开 API 文档）：v4/v5 同线格式——每方向
//!   16B 明文 salt，key = Argon2id(psk_utf8, salt, t=3, m=8KiB,
//!   p=1, out=32)[:16]，AES-128-GCM，nonce 为 12B 小端计数器
//!   逐次 seal 递增；帧 = seal(7B 头 [0x04,0,0,padLen_be,
//!   payloadLen_be]) || padding || seal(payload)，padding 偶数
//!   下标字节与 payload 密文同下标字节互换（swap）；请求头
//!   [0x01, cmd, clientID_len, clientID, hostlen, host, port_be]，
//!   cmd: ping=0 / connect=1 / connect-v2(reuse)=5 / udp=6；
//!   响应首字节 tunnel=0 / pong=1 / error=2（后跟 1B 错误码 +
//!   1B 长度 + 消息）；官方服务端不主动发 tunnel 回复，
//!   回复随目标首批下行数据捎带，客户端须懒读剥离、
//!   不能等回复才转发（否则与 echo/HTTP 类目标死锁，
//!   2026-12-22 官方 snell-server v6.0.0 实测确认）；UDP-over-TCP 数据报请求 [0x01, hostlen, host,
//!   port_be, datalen_be, data]，响应 [hostlen, host, port_be,
//!   datalen_be, data]（无 cmd 字节）。
//! - 首帧 padding 取 0x100..0x1FF 随机长度（公开分析所述
//!   首包整形范围）；后续帧小随机 padding。动态记录大小是
//!   发送方策略而非线格式要求，本实现以 16KiB 上限分帧。
//!
//! 未与真实 snell-server 互通实测（无服务端/真机环境）；
//! 回环假服务器按上述公开线格式脚本化验证。
//!
//! Snell v6：内层请求/响应与密码学不变（Argon2id 同
//! 参数、AES-128-GCM、7B 头、地址编码）、无 obfs、
//! mode=default/unshaped/unsafe-raw、PSK 12-255B、无
//! QUIC Proxy Mode。default 的 PSK 派生 profile（salt
//! 打散/掩码、per-record prefix AAD、padding 生成与
//! 目标、padding/密文 mix、chunk 调度）已按公开协议
//! 说明的线格式事实独立重写（证据链见
//! docs/snell-v6.md，未复制 GPL 代码）；unshaped 为
//! 明文 salt + padLen=0 帧、unsafe-raw 为 7B 明文头 +
//! 明文 payload，三 mode 零记录均无 payload seal。
//! 与官方 snell-server v6.0.0 的本地实测结果见
//! docs/interop-testing.md。
//!
//! userkey / ClientID：Surge 手册无此客户端参数；
//! mihomo（v6）、sing-box、Stash 的 `userkey`（Clash
//! `user-key`）为多用户服务端分配的用户密钥，作请求头
//! ClientID 原样发送（UTF-8，≤255B），psk 仍是传输
//! 共享密钥。TCP connect/connect-v2 与 UDP-over-TCP
//! 请求头均携带；空 userkey 发送 clientID_len=0，
//! 与此前行为一致。官方 snell-server 为单 PSK 服务端，
//! 带 userkey 连接的实测结果见 docs/interop-testing.md。

use std::sync::Arc;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Key, Nonce};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::config::NodeConfig;
use crate::quic_client::{Event, EventSink, StreamCmd};

pub const CMD_PING: u8 = 0;
pub const CMD_CONNECT: u8 = 1;
pub const CMD_CONNECT_V2: u8 = 5;
pub const CMD_UDP: u8 = 6;
pub const CMD_UDP_FORWARD: u8 = 1;
pub const REPLY_TUNNEL: u8 = 0;
pub const REPLY_PONG: u8 = 1;
pub const REPLY_ERROR: u8 = 2;

/// 单帧 payload 上限（公开分析的 payloadSizeMask 0x3FFF）。
pub const MAX_PAYLOAD: usize = 0x3FFF;
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 7;

/// Argon2id(psk, salt, t=3, m=8KiB, p=1)[:16]。
pub fn derive_key(psk: &[u8], salt: &[u8]) -> Result<[u8; 16], String> {
    let params = argon2::Params::new(8, 3, 1, Some(32))
        .map_err(|e| format!("argon2 参数无效：{e}"))?;
    let argon = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    );
    let mut out = [0u8; 32];
    argon
        .hash_password_into(psk, salt, &mut out)
        .map_err(|e| format!("argon2 派生失败：{e}"))?;
    let mut key = [0u8; 16];
    key.copy_from_slice(&out[..16]);
    Ok(key)
}

fn nonce_bytes(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

/// padding 偶数下标与密文同下标互换（自逆）。
fn swap_padding(padding: &mut [u8], cipher: &mut [u8]) {
    let mut i = 0;
    while i < padding.len() {
        if i < cipher.len() {
            std::mem::swap(&mut padding[i], &mut cipher[i]);
        }
        i += 2;
    }
}

/// 一方向的帧编码器：首帧带 salt。
pub struct FrameEncoder {
    cipher: Aes128Gcm,
    salt: [u8; SALT_LEN],
    counter: u64,
    first: bool,
    /// true=v4/v5 padding+swap 整形；false=v6 unshaped
    /// （padLen=0、无 swap，公开语义「AES only, no shaping」）。
    shaped: bool,
}

impl FrameEncoder {
    pub fn new(psk: &[u8]) -> Result<Self, String> {
        let salt_vec = crate::random_bytes(SALT_LEN);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&salt_vec);
        Self::with_salt(psk, salt)
    }

    pub fn with_salt(psk: &[u8], salt: [u8; SALT_LEN]) -> Result<Self, String> {
        Self::with_salt_shaped(psk, salt, true)
    }

    pub fn with_salt_shaped(
        psk: &[u8],
        salt: [u8; SALT_LEN],
        shaped: bool,
    ) -> Result<Self, String> {
        let key = derive_key(psk, &salt)?;
        Ok(Self {
            cipher: Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(&key)),
            salt,
            counter: 0,
            first: true,
            shaped,
        })
    }

    /// v6 unshaped 编码器（随机 salt）。
    pub fn new_unshaped(psk: &[u8]) -> Result<Self, String> {
        let salt_vec = crate::random_bytes(SALT_LEN);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&salt_vec);
        Self::with_salt_shaped(psk, salt, false)
    }

    /// 原地加密 buf 并返回 tag：避免每帧 sealed Vec 分配+拷贝。
    fn seal_in_place(&mut self, buf: &mut [u8]) -> [u8; TAG_LEN] {
        let nonce = nonce_bytes(self.counter);
        self.counter += 1;
        let tag = self
            .cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &[],
                buf,
            )
            .expect("AES-GCM seal");
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(&tag);
        out
    }

    /// 编码一个 payload（可为空 = 半关闭零帧；超上限自动分帧）。
    pub fn encode(&mut self, payload: &[u8]) -> Vec<u8> {
        // 预分配：帧数 * (头+tag+padding 上限+tag) + payload + salt。
        let frames = payload.len().div_ceil(MAX_PAYLOAD).max(1);
        let mut out = Vec::with_capacity(
            SALT_LEN + payload.len() + frames * (HEADER_LEN + 2 * TAG_LEN + 0x200),
        );
        self.encode_into(&mut out, payload);
        out
    }

    /// 编码并追加到已有缓冲：每帧直接在 out 尾部原地组装
    /// 加密，不再每帧分配独立 Vec 再 extend 拷贝一遍。
    pub fn encode_into(&mut self, out: &mut Vec<u8>, payload: &[u8]) {
        if self.first {
            out.extend_from_slice(&self.salt);
        }
        if payload.is_empty() {
            self.encode_frame_into(out, &[]);
            self.first = false;
            return;
        }
        for chunk in payload.chunks(MAX_PAYLOAD) {
            self.encode_frame_into(out, chunk);
            self.first = false;
        }
    }

    fn encode_frame_into(&mut self, out: &mut Vec<u8>, payload: &[u8]) {
        let pad_len = if !self.shaped {
            0
        } else if self.first {
            0x100 + (crate::random_u32() % 0x100) as usize
        } else {
            (crate::random_u32() % 64) as usize
        };
        self.encode_frame_with_padding_into(out, payload, pad_len);
    }

    /// 固定 padding 长度编码（测试向量用）。
    pub fn encode_frame_with_padding(
        &mut self,
        payload: &[u8],
        pad_len: usize,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            HEADER_LEN + TAG_LEN + pad_len + payload.len() + TAG_LEN,
        );
        self.encode_frame_with_padding_into(&mut out, payload, pad_len);
        out
    }

    /// 单次分配 + 原地加密：布局 seal(头) || padding ||
    /// seal(payload)，与原多 Vec 拼接的线格式逐字节一致
    /// （padding 随机内容除外）。追加模式下直接在 out 尾部
    /// resize 出帧空间原地组装，零额外分配/拷贝。
    fn encode_frame_with_padding_into(
        &mut self,
        out: &mut Vec<u8>,
        payload: &[u8],
        pad_len: usize,
    ) {
        let header_len = HEADER_LEN + TAG_LEN;
        let frame_off = out.len();
        let payload_off = frame_off + header_len + pad_len;
        out.resize(payload_off + payload.len() + TAG_LEN, 0);
        out[frame_off] = 0x04;
        out[frame_off + 3..frame_off + 5]
            .copy_from_slice(&(pad_len as u16).to_be_bytes());
        out[frame_off + 5..frame_off + 7]
            .copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let tag = self.seal_in_place(&mut out[frame_off..frame_off + HEADER_LEN]);
        out[frame_off + HEADER_LEN..frame_off + header_len]
            .copy_from_slice(&tag);
        if pad_len > 0 {
            getrandom::fill(
                &mut out[frame_off + header_len..payload_off],
            )
            .expect("system CSPRNG unavailable");
        }
        out[payload_off..payload_off + payload.len()]
            .copy_from_slice(payload);
        let tag = self.seal_in_place(
            &mut out[payload_off..payload_off + payload.len()],
        );
        out[payload_off + payload.len()..].copy_from_slice(&tag);
        if self.shaped && pad_len > 0 {
            let (head, sealed_payload) = out[frame_off..].split_at_mut(header_len + pad_len);
            swap_padding(&mut head[header_len..], sealed_payload);
        }
    }
}

/// 一方向的帧解码器：喂任意分片，产出明文 payload 列表。
/// 空 payload 帧以空 Vec 产出（半关闭信号），调用方据此 EOF。
/// 游标推进 + 原地解密：此前每帧 drain(..need).collect() 既
/// 分配又搬移剩余缓冲；现在只在游标过半时偶尔压实一次。
pub struct FrameDecoder {
    psk: Vec<u8>,
    cipher: Option<Aes128Gcm>,
    counter: u64,
    buf: Vec<u8>,
    /// buf 中已消费前缀长度（游标）。
    pos: usize,
    /// 已解密的帧头 (pad_len, payload_len)，等待帧体到齐。
    pending: Option<(usize, usize)>,
    shaped: bool,
}

impl FrameDecoder {
    pub fn new(psk: &[u8]) -> Self {
        Self::with_shaped(psk, true)
    }

    pub fn with_shaped(psk: &[u8], shaped: bool) -> Self {
        Self {
            psk: psk.to_vec(),
            cipher: None,
            counter: 0,
            buf: Vec::new(),
            pos: 0,
            pending: None,
            shaped,
        }
    }

    /// 原地解密 buf[start..start+len]（尾随 TAG_LEN 字节为 tag），
    /// 明文留在原地。
    fn open_in_place(
        &mut self,
        start: usize,
        len: usize,
    ) -> Result<(), String> {
        let nonce = nonce_bytes(self.counter);
        self.counter += 1;
        let (body, tag) = self.buf[start..start + len + TAG_LEN]
            .split_at_mut(len);
        let tag = aes_gcm::Tag::from_slice(tag);
        self.cipher
            .as_ref()
            .expect("cipher set")
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &[],
                body,
                tag,
            )
            .map_err(|_| {
                "snell AEAD 解密失败（psk 不符或线格式不符）".to_string()
            })
    }

    /// 未消费残留字节数（含已解密帧头等待帧体的情形）：
    /// reuse 回池前断言无残留用，残留说明对端在零帧后
    /// 又发了数据/半帧，该流不得复用。
    pub fn residual_len(&self) -> usize {
        (self.buf.len() - self.pos)
            + if self.pending.is_some() {
                HEADER_LEN + TAG_LEN
            } else {
                0
            }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        // 压实：游标已消费过半才搬移，避免每帧 memmove。
        if self.pos > 0 && self.pos * 2 >= self.buf.len() {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            let avail = self.buf.len() - self.pos;
            if self.cipher.is_none() {
                if avail < SALT_LEN {
                    break;
                }
                let mut salt = [0u8; SALT_LEN];
                salt.copy_from_slice(
                    &self.buf[self.pos..self.pos + SALT_LEN],
                );
                self.pos += SALT_LEN;
                let key = derive_key(&self.psk, &salt)?;
                self.cipher =
                    Some(Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(&key)));
                continue;
            }
            if self.pending.is_none() {
                let need = HEADER_LEN + TAG_LEN;
                if avail < need {
                    break;
                }
                self.open_in_place(self.pos, HEADER_LEN)?;
                let header = &self.buf[self.pos..self.pos + HEADER_LEN];
                if header[0] != 0x04 {
                    return Err(format!(
                        "snell 帧头不符：{:02x?}",
                        &header[..7]
                    ));
                }
                let pad_len =
                    u16::from_be_bytes([header[3], header[4]]) as usize;
                let payload_len =
                    u16::from_be_bytes([header[5], header[6]]) as usize;
                if payload_len > MAX_PAYLOAD {
                    return Err(format!(
                        "snell payload 过大：{payload_len} > {MAX_PAYLOAD}"
                    ));
                }
                self.pos += need;
                self.pending = Some((pad_len, payload_len));
                continue;
            }
            let (pad_len, payload_len) = self.pending.unwrap();
            let need = pad_len + payload_len + TAG_LEN;
            if avail < need {
                break;
            }
            if self.shaped && pad_len > 0 {
                let (padding, sealed_payload) = self.buf
                    [self.pos..self.pos + need]
                    .split_at_mut(pad_len);
                swap_padding(padding, sealed_payload);
            }
            let payload_start = self.pos + pad_len;
            self.open_in_place(payload_start, payload_len)?;
            let payload =
                self.buf[payload_start..payload_start + payload_len]
                    .to_vec();
            self.pos += need;
            self.pending = None;
            out.push(payload);
        }
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        Ok(out)
    }
}

/// 请求头：[0x01, cmd, clientID_len, clientID,
/// (hostlen, host, port_be)?]。client_id 为 userkey 的
/// UTF-8 字节（空=clientID_len 0）；超 255B 明确报错
/// 不截断（config 校验另有同口径防御）。
pub fn request_header(
    cmd: u8,
    client_id: &[u8],
    host: Option<(&str, u16)>,
) -> Result<Vec<u8>, String> {
    if client_id.len() > 255 {
        return Err(format!(
            "snell userkey 须为至多 255 字节（实际 {} 字节）",
            client_id.len()
        ));
    }
    let mut out = Vec::with_capacity(3 + client_id.len() + 32);
    out.push(0x01);
    out.push(cmd);
    out.push(client_id.len() as u8);
    out.extend_from_slice(client_id);
    if let Some((host, port)) = host {
        let hb = host.as_bytes();
        if hb.is_empty() || hb.len() > 255 {
            return Err(format!("snell 目标主机名长度无效：{}", hb.len()));
        }
        out.push(hb.len() as u8);
        out.extend_from_slice(hb);
        out.extend_from_slice(&port.to_be_bytes());
    }
    Ok(out)
}

/// UDP 数据报请求明文（一记录一包，无长度字段）：
/// [1, 地址, payload]，地址域名 [hostlen,host,port] /
/// IPv4 [0,4,ip,port] / IPv6 [0,6,ip,port]。
pub fn udp_request(host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(1 + 19 + payload.len());
    out.push(CMD_UDP_FORWARD);
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            out.extend_from_slice(&[0, 4]);
            out.extend_from_slice(&ip.octets());
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            out.extend_from_slice(&[0, 6]);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let hb = host.as_bytes();
            if hb.is_empty() || hb.len() > 255 {
                return Err("snell UDP 目标主机名长度无效".into());
            }
            out.push(hb.len() as u8);
            out.extend_from_slice(hb);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// UDP 数据报响应明文（假服务器/测试用；客户端只解码）：
/// [4,ipv4,port,payload] / [6,ipv6,port,payload]。
/// host 须为 IP 字面量（服务端响应恒为 IP）。
pub fn udp_response(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 18 + payload.len());
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(ip)) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
        }
        _ => {
            out.push(4);
            let ip = host
                .parse::<std::net::Ipv4Addr>()
                .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// 解析一个 UDP 响应数据报（整记录明文，无长度字段，
/// payload 为地址头后全部字节）。地址头不完整返回
/// Ok(None)。返回 (host, port, payload, 消耗字节数=全长)。
pub fn parse_udp_response(
    buf: &[u8],
) -> Result<Option<(String, u16, Vec<u8>, usize)>, String> {
    if buf.is_empty() {
        return Ok(None);
    }
    let (host, header_len) = match buf[0] {
        4 => {
            if buf.len() < 1 + 4 + 2 {
                return Ok(None);
            }
            (
                std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4])
                    .to_string(),
                1 + 4 + 2,
            )
        }
        6 => {
            if buf.len() < 1 + 16 + 2 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            (
                std::net::Ipv6Addr::from(octets).to_string(),
                1 + 16 + 2,
            )
        }
        other => {
            return Err(format!(
                "snell UDP 响应地址类型未知：{other}（须 4/6）"
            ))
        }
    };
    let port = u16::from_be_bytes([
        buf[header_len - 2],
        buf[header_len - 1],
    ]);
    Ok(Some((
        host,
        port,
        buf[header_len..].to_vec(),
        buf.len(),
    )))
}

// MARK: - Snell v6（PSK 派生 profile 整形层）
//
// 依据链（详见 docs/snell-v6.md）：Surge 手册/博客确认三
// mode 与 profile 概念；OpenSnell 公开文档确认内层不变与
// salt 打散/header-AAD/padding-swap 三类外层行为；
// mihomo v1.19.34（PR #3410）公开说明其派生遵循
// SagerNet/sing-snell 发布的协议说明、且已与官方
// snell-server 6.0.0 三 mode 实测互通。本节只取协议线
// 格式事实（常数/公式/帧布局，互操作必需），Rust 代码
// 为独立重写，未复制任何 GPL 实现代码。
//
// 线格式（default）：每方向首记录前置 salt block
// （16B salt 经 PSK 派生置换打散 + XOR 掩码，埋入
// fill_padding(0xffffffff) 生成的整形填充块）；每记录 =
// 明文 prefix（长度 PSK 派生、内容 fill_padding(seq)，
// 作 header seal 的 AAD）|| seal(7B 头, AAD=prefix) ||
// padding（fill_padding(seq)，作 payload seal 的 AAD）
// || seal(payload, AAD=padding)；seal 后 padding 与
// payload 密文按 PSK 派生 mix 模式互换字节（自逆，
// 解码先逆 mix 再验 payload）。payload=0 的零记录只有
// header seal + padding、无 payload seal（nonce 只进
// 一步），三 mode 均有零记录半关闭信号，reuse 可用。
// 记录 payload 上限 0xFFFF，default 发送分片走 PSK
// 派生 chunk 调度（首记录 cap、步进、空闲重置）。
// unshaped：明文 salt + 7B 头 AEAD 帧、padLen 恒 0
// （非 0 报错）、零记录无 payload seal。
// unsafe-raw：7B 明文头（padLen 恒 0）+ 明文 payload，
// 零记录为 payloadLen=0 的头；无加密、无 PSK 认证。

/// Snell v6 mode（Surge 手册三值；空字符串等同 default）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnellV6Mode {
    /// PSK 派生整形 + AES-128-GCM。
    Default,
    /// AES-128-GCM only，无整形。
    Unshaped,
    /// 明文头 + 明文 payload，无加密。
    UnsafeRaw,
}

impl SnellV6Mode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "default" => Ok(Self::Default),
            "unshaped" => Ok(Self::Unshaped),
            "unsafe-raw" => Ok(Self::UnsafeRaw),
            other => Err(format!(
                "snell v6 mode={other} 未知（default/unshaped/unsafe-raw）"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Unshaped => "unshaped",
            Self::UnsafeRaw => "unsafe-raw",
        }
    }

    /// 尚缺的公开可复现规范条目：三 mode 线格式均已按
    /// 公开协议说明实现（见 docs/snell-v6.md 证据链），
    /// 无缺失条目。
    pub fn missing_spec(self) -> &'static [&'static str] {
        &[]
    }
}

/// 解析校验后的 Snell v6 参数。Debug 输出脱敏 PSK。
#[derive(Clone)]
pub struct SnellV6Params {
    pub mode: SnellV6Mode,
    pub psk: Vec<u8>,
    pub reuse: bool,
    /// UDP 转发端口（0=与 TCP 同端口），语义同 v5。
    pub udp_port: u16,
}

impl std::fmt::Debug for SnellV6Params {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnellV6Params")
            .field("mode", &self.mode)
            .field("psk", &format_args!("<{} bytes redacted>", self.psk.len()))
            .field("reuse", &self.reuse)
            .field("udp_port", &self.udp_port)
            .finish()
    }
}

impl SnellV6Params {
    /// version 必须为 6、PSK 12-255 字节、obfs 必须关。
    pub fn from_config(cfg: &NodeConfig) -> Result<Self, String> {
        if cfg.snell_version != 6 {
            return Err(format!(
                "snell v6 参数解析要求 version=6（实际 version={}）",
                cfg.snell_version
            ));
        }
        let psk = cfg.psk.as_bytes();
        if !(12..=255).contains(&psk.len()) {
            return Err(format!(
                "snell v6 psk 须为 12-255 字节（实际 {} 字节）",
                psk.len()
            ));
        }
        match cfg.obfs.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "none" => {}
            other => {
                return Err(format!(
                    "snell v6 不支持 obfs={other}（整形由 PSK 派生）"
                ))
            }
        }
        Ok(Self {
            mode: SnellV6Mode::parse(&cfg.mode)?,
            psk: psk.to_vec(),
            reuse: cfg.reuse,
            udp_port: cfg.udp_port,
        })
    }
}

/// v6 编解码失败错误（psk/mode 不符或线格式不符）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnellV6Error {
    pub mode: SnellV6Mode,
}

impl std::fmt::Display for SnellV6Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "snell v6（mode={}）编解码失败（psk/mode 可能不符）",
            self.mode.as_str(),
        )
    }
}

impl std::error::Error for SnellV6Error {}

// --- PSK 派生 profile（协议事实常数，见 docs/snell-v6.md） ---

const V6_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
const V6_DOMAIN_MUL: u64 = 0xd6e8_feb8_6659_fd93;
const V6_NS_ADD: u64 = 0xa076_1d64_78bd_642f;
const V6_COEF_B: u64 = 0x5899_65cc_7537_4cc3;
const V6_ADD_B: u64 = 0x33a2_13ec_50ff_e2e9;
const V6_COEF_A: u64 = 0xe703_7ed1_a0b4_28db;
const V6_ADD_A: u64 = 0x8f39_07f7_b2b8_0c35;
const V6_SALT_NS_XOR: u64 = 0xdaa6_6d2c_7ddf_743f;
const V6_MAX_EXTRA_PADDING: usize = 0x02da;
const V6_MAX_PAYLOAD: usize = 0xffff;
/// profile secret 的 BLAKE2b 输入前缀（24B 协议常数）。
const V6_PROFILE_SEED: [u8; 24] = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94,
    0x33, 0x18, 0xc0, 0x6e, 0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
];
/// padding generator 0 的低 nibble 位旋转表（协议常数）。
const V6_BIT_TABLE: [u8; 128] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
    0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
    0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
    0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
    0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
    0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f,
];

// label 编号（协议事实）：同一编号在不同 domain 下复用。
mod v6_label {
    pub const PADDING: u32 = 0;
    pub const BIT_PERCENT: u32 = 1;
    pub const MOTIF: u32 = 2;
    pub const MIX_OFFSET: u32 = 3;
    pub const SALT: u32 = 3;
    pub const PROFILE_ID: u32 = 5;
    pub const GENERATOR: u32 = 6;
    pub const PAD_MIN: u32 = 7;
    pub const PAD_MAX: u32 = 8;
    pub const PAD_COUNT: u32 = 9;
    pub const PAD_INTERVAL: u32 = 10;
    pub const SMALL_LIMIT: u32 = 11;
    pub const BIT_MIN: u32 = 12;
    pub const BIT_MAX: u32 = 13;
    pub const PREFIX_MIN: u32 = 14;
    pub const PREFIX_MAX: u32 = 15;
    pub const MIX_MODE: u32 = 16;
    pub const MIX_ROUNDS: u32 = 17;
    pub const MIX_STRIDE: u32 = 18;
    pub const MIX_OFFSET_BASE: u32 = 19;
    pub const MIX_BLOCK: u32 = 20;
    pub const CHUNK_POLICY: u32 = 21;
    pub const CHUNK_INITIAL: u32 = 22;
    pub const CHUNK_MAX: u32 = 23;
    pub const CHUNK_STEP: u32 = 24;
    pub const CHUNK_JITTER: u32 = 25;
    pub const CHUNK_BUCKET: u32 = 26;
    pub const IDLE_RESET: u32 = 27;
    pub const WRITE_POLICY: u32 = 28;
    pub const WRITE_FIRST: u32 = 29;
    pub const WRITE_BUCKET: u32 = 30;
    pub const WRITE_SEQ: u32 = 31;
    pub const WRITE_JITTER: u32 = 32;
    pub const RECORD_PREFIX: u32 = 33;
    pub const PAYLOAD_PAD: u32 = 34;
    pub const WRITE_TARGET: u32 = 35;
    pub const WRITE_JITTER_V: u32 = 36;
    pub const WRITE_NEXT: u32 = 37;
    pub const CHUNK_SIZE: u32 = 38;
    pub const CHUNK_JITTER_V: u32 = 39;
}
const V6_DOMAIN_HANDSHAKE: u32 = 0x7053;
const V6_DOMAIN_MIX_HANDSHAKE: u32 = 0x51a7;
const V6_DOMAIN_CHUNK_INITIAL: u32 = 0xf17c;

fn v6_mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

fn v6_prf32_fold(ns: u64, label: u32, a: u64, b: u64) -> u32 {
    let x = ns
        ^ b.wrapping_mul(V6_COEF_B).wrapping_add(V6_ADD_B)
        ^ (label as u64).wrapping_mul(V6_GAMMA)
        ^ a.wrapping_mul(V6_COEF_A).wrapping_add(V6_ADD_A);
    let y = v6_mix64(x);
    (y ^ (y >> 32)) as u32
}

fn v6_pick(raw: u32, lo: usize, hi: usize) -> usize {
    debug_assert!(hi >= lo);
    lo + (raw as usize) % (hi - lo + 1)
}

#[derive(Clone, Copy)]
struct V6Namespaces {
    profile: u64,
    prefix: u64,
    motif: u64,
    salt: u64,
    mix: u64,
    chunk: u64,
    write: u64,
}

impl V6Namespaces {
    fn derive(secret: &[u8; 32], label: u32, seed: u64) -> u64 {
        let word = |i: usize| {
            u64::from_le_bytes(secret[i..i + 8].try_into().unwrap())
        };
        v6_mix64(
            (label as u64).wrapping_mul(V6_DOMAIN_MUL)
                ^ seed.wrapping_add(V6_NS_ADD)
                ^ word(0)
                ^ word(8).wrapping_add(V6_GAMMA)
                ^ word(16).rotate_left(17)
                ^ word(24).rotate_right(11),
        )
    }

    fn new(psk: &[u8]) -> Self {
        use blake2::digest::{Update, VariableOutput};
        let mut hasher =
            blake2::Blake2bVar::new(32).expect("32-byte output");
        hasher.update(&V6_PROFILE_SEED);
        hasher.update(psk);
        let mut secret = [0u8; 32];
        hasher
            .finalize_variable(&mut secret)
            .expect("32-byte output");
        use v6_label as l;
        Self {
            profile: Self::derive(&secret, l::PROFILE_ID, 0xb46c_2e7d_9a15_38f1),
            prefix: Self::derive(&secret, l::PADDING, 0x5d92_17c0_83e6_4ab9),
            motif: Self::derive(&secret, l::MOTIF, 0xa71f_0c54_d839_6e2b),
            salt: Self::derive(&secret, l::SALT, 0x3e8a_91b5_2740_f6cd),
            mix: Self::derive(&secret, l::MIX_MODE, 0xc9f4_260b_7d1e_835a),
            chunk: Self::derive(&secret, l::CHUNK_POLICY, 0x62d0_b5e1_9c4a_783f),
            write: Self::derive(&secret, l::WRITE_POLICY, 0x917b_3c48_e6a2_05d4),
        }
    }

    fn for_label(&self, label: u32) -> u64 {
        use v6_label as l;
        match label {
            l::PADDING | l::BIT_PERCENT | l::PREFIX_MIN | l::PREFIX_MAX
            | l::RECORD_PREFIX | l::PAYLOAD_PAD => self.prefix,
            l::MOTIF => self.motif,
            l::MIX_OFFSET | l::MIX_MODE | l::MIX_ROUNDS | l::MIX_STRIDE
            | l::MIX_OFFSET_BASE | l::MIX_BLOCK => self.mix,
            l::CHUNK_POLICY | l::CHUNK_INITIAL | l::CHUNK_MAX
            | l::CHUNK_STEP | l::CHUNK_JITTER | l::CHUNK_BUCKET
            | l::CHUNK_SIZE | l::CHUNK_JITTER_V => self.chunk,
            l::WRITE_POLICY | l::WRITE_FIRST | l::WRITE_BUCKET
            | l::WRITE_SEQ | l::WRITE_JITTER | l::WRITE_TARGET
            | l::WRITE_JITTER_V | l::WRITE_NEXT => self.write,
            _ => self.profile,
        }
    }

    fn prf32(&self, label: u32, a: u32, b: u32) -> u32 {
        v6_prf32_fold(self.for_label(label), label, a as u64, b as u64)
    }

    /// 静态 profile 值：a=0、b=domain。
    fn prf_static(&self, label: u32, domain: u32) -> u32 {
        v6_prf32_fold(self.for_label(label), label, 0, domain as u64)
    }

    fn prf_bytes(&self, label: u32, seq: u32, out: &mut [u8]) {
        let mut seed = self.for_label(label)
            ^ (seq as u64)
                .wrapping_mul(V6_DOMAIN_MUL)
                .wrapping_add(0xb57d_e1f3_f82c_b33f)
            ^ (label as u64).wrapping_mul(0xa24b_aed4_963e_e407)
            ^ (out.len() as u64)
                .wrapping_mul(0x1656_67b1_9e37_79f9)
                .wrapping_add(0x0d4c_d3e7_b14a_36d7);
        for chunk in out.chunks_mut(8) {
            seed = seed.wrapping_add(V6_GAMMA);
            let block = v6_mix64(seed).to_le_bytes();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
}

/// 由 PSK 派生的整形 profile（双端独立派生、必须逐值一致）。
struct V6Profile {
    ns: V6Namespaces,
    generator: u32,
    pad_min: usize,
    pad_max: usize,
    pad_count: u32,
    pad_interval: u32,
    small_limit: usize,
    bit_min: u32,
    bit_max: u32,
    prefix_min: usize,
    prefix_max: usize,
    mix_mode: u32,
    mix_rounds: u32,
    mix_stride: usize,
    mix_offset_base: usize,
    mix_block: usize,
    chunk_policy: u32,
    chunk_initial: usize,
    first_record_cap: usize,
    chunk_max: usize,
    chunk_step: usize,
    chunk_jitter: usize,
    idle_reset_sec: i64,
    write_policy: u32,
    write_first: u32,
    chunk_buckets: [usize; 8],
    write_buckets: [usize; 8],
    write_seq: [usize; 8],
    write_jitter: usize,
    write_jitter_pct: usize,
    /// generator 参数 g1..g6。
    g: [usize; 6],
    salt_block_len: usize,
    mix_stride_handshake: usize,
    mix_rounds_handshake: u32,
}

impl V6Profile {
    fn new(psk: &[u8]) -> Self {
        use v6_label as l;
        let ns = V6Namespaces::new(psk);
        let pick = |label: u32, domain: u32, lo: usize, hi: usize| {
            v6_pick(ns.prf_static(label, domain), lo, hi)
        };
        let pad_min = pick(l::PAD_MIN, 0, 0x18, 0xa0);
        let pad_max = (pad_min + pick(l::PAD_MAX, 0, 0xa0, 0x3c0))
            .min(V6_MAX_EXTRA_PADDING);
        // 握手 salt block：prefix 长度区间与实际长度。
        let hs_min = pick(l::PREFIX_MIN, V6_DOMAIN_HANDSHAKE, 0x10, 0x60);
        let hs_max = (hs_min
            + pick(l::PREFIX_MAX, V6_DOMAIN_HANDSHAKE, 0x10, 0xa0))
        .min(0x80);
        let salt_prefix_len = pick(
            l::RECORD_PREFIX,
            V6_DOMAIN_HANDSHAKE,
            hs_min.min(hs_max),
            hs_max,
        );
        let prefix_min = pick(l::PREFIX_MIN, 0, 0x08, 0x50);
        let prefix_max =
            (prefix_min + pick(l::PREFIX_MAX, 0, 0x10, 0xa0)).min(0x80);
        let chunk_initial = pick(l::CHUNK_INITIAL, 0, 0x200, 0x05b4)
            .clamp(0x60, 0x05b4);
        let first_record_cap = pick(
            l::CHUNK_INITIAL,
            V6_DOMAIN_CHUNK_INITIAL,
            0x100,
            0x300,
        )
        .clamp(0x100, chunk_initial.min(0x300));
        let chunk_max =
            pick(l::CHUNK_MAX, 0, 0x2000, 0x3fff).max(chunk_initial);
        let mut profile = Self {
            ns,
            generator: ns.prf_static(l::GENERATOR, 0) & 3,
            pad_min,
            pad_max,
            pad_count: pick(l::PAD_COUNT, 0, 2, 8) as u32,
            pad_interval: pick(l::PAD_INTERVAL, 0, 2, 0x0b) as u32,
            small_limit: pick(l::SMALL_LIMIT, 0, 0x60, 0x300),
            bit_min: pick(l::BIT_MIN, 0, 0x18, 0x29) as u32,
            bit_max: pick(l::BIT_MAX, 0, 0x3a, 0x4c) as u32,
            prefix_min: prefix_min.min(prefix_max),
            prefix_max,
            mix_mode: ns.prf_static(l::MIX_MODE, 0) % 3,
            mix_rounds: pick(l::MIX_ROUNDS, 0, 1, 3) as u32,
            mix_stride: pick(l::MIX_STRIDE, 0, 2, 13),
            mix_offset_base: pick(l::MIX_OFFSET_BASE, 0, 0, 15),
            mix_block: pick(l::MIX_BLOCK, 0, 8, 0x40),
            chunk_policy: ns.prf_static(l::CHUNK_POLICY, 0) % 3,
            chunk_initial,
            first_record_cap,
            chunk_max,
            chunk_step: pick(l::CHUNK_STEP, 0, 0x400, 0x1000).min(0x0b68),
            chunk_jitter: pick(l::CHUNK_JITTER, 0, 0x10, 0xc0).min(0x0b6),
            idle_reset_sec: pick(l::IDLE_RESET, 0, 0x0c, 0x5a) as i64,
            write_policy: ns.prf_static(l::WRITE_POLICY, 0) % 3,
            write_first: pick(l::WRITE_FIRST, 0, 4, 8) as u32,
            chunk_buckets: [0; 8],
            write_buckets: [0; 8],
            write_seq: [0; 8],
            write_jitter: pick(l::WRITE_JITTER, 0, 0x08, 0x60),
            write_jitter_pct: pick(l::WRITE_POLICY, 0x504c, 8, 0x30),
            g: [
                pick(l::GENERATOR, 1, 0x18, 0x80),
                pick(l::GENERATOR, 2, 0x10, 0x60),
                pick(l::GENERATOR, 3, 0x10, 0x60),
                pick(l::GENERATOR, 4, 0x00, 0x09),
                pick(l::GENERATOR, 5, 0x01, 0x08),
                pick(l::GENERATOR, 6, 0x07, 0x17),
            ],
            salt_block_len: SALT_LEN + salt_prefix_len,
            mix_stride_handshake: pick(
                l::MIX_STRIDE,
                V6_DOMAIN_MIX_HANDSHAKE,
                0x11,
                0xfb,
            ),
            mix_rounds_handshake: pick(
                l::MIX_ROUNDS,
                V6_DOMAIN_MIX_HANDSHAKE,
                1,
                4,
            ) as u32,
        };
        for i in 0..8 {
            profile.chunk_buckets[i] =
                pick(l::CHUNK_BUCKET, i as u32, 0x1000, chunk_max);
            profile.write_buckets[i] =
                pick(l::WRITE_BUCKET, i as u32, 0x140, 0x05b4);
            profile.write_seq[i] =
                pick(l::WRITE_SEQ, i as u32, 0x168, 0x05b4);
        }
        profile
    }

    fn record_prefix_len(&self, seq: u32) -> usize {
        v6_pick(
            self.ns.prf32(v6_label::RECORD_PREFIX, seq, 0),
            self.prefix_min,
            self.prefix_max,
        )
    }

    fn chunk_payload_limit(&self, seq: u32, chunk_size: usize) -> usize {
        let mut size = if chunk_size == 0 {
            self.chunk_initial
        } else {
            chunk_size
        };
        match self.chunk_policy {
            1 => {
                let idx = (self.ns.prf32(
                    v6_label::CHUNK_SIZE,
                    seq,
                    size as u32,
                ) % 8) as usize;
                size = self.chunk_buckets[idx];
            }
            2 => {
                let raw = self.ns.prf32(
                    v6_label::CHUNK_JITTER_V,
                    seq,
                    size as u32,
                );
                let jitter = (raw as usize) % (self.chunk_jitter * 2 + 1);
                size = size + jitter - self.chunk_jitter.min(size + jitter);
                // 上式等价 size+jitter-chunk_jitter（jitter<=2*chunk_jitter
                // 且 size>=chunk_initial>chunk_jitter，不下溢）。
            }
            _ => {}
        }
        size.clamp(0x40, self.chunk_max)
    }

    fn next_chunk_size(&self, chunk_size: usize) -> usize {
        if chunk_size == 0 {
            self.chunk_initial
        } else {
            (chunk_size + self.chunk_step).min(self.chunk_max)
        }
    }

    /// 记录 padding 长度：基础整形 + write target 补齐 +
    /// 首记录最小 overhead。total_len 为首记录 salt block
    /// 长度（非首记录为 0）。
    fn padding_len(
        &self,
        seq: u32,
        payload_len: usize,
        prefix_len: usize,
        salt_prefix_len: usize,
        total_len: usize,
    ) -> usize {
        let mut pad = 0;
        if seq < self.pad_count
            || (payload_len > 0 && payload_len <= self.small_limit)
            || (self.pad_interval > 0 && seq % self.pad_interval == 0)
        {
            pad = v6_pick(
                self.ns
                    .prf32(v6_label::PAYLOAD_PAD, seq, payload_len as u32),
                self.pad_min,
                self.pad_max,
            );
        }
        let tag_len = if payload_len > 0 { TAG_LEN } else { 0 };
        let frame_len = total_len
            + prefix_len
            + HEADER_LEN
            + TAG_LEN
            + pad
            + payload_len
            + tag_len;
        let target = self.write_target(seq, frame_len);
        if target > frame_len {
            pad += (target - frame_len).min(V6_MAX_EXTRA_PADDING);
        }
        if total_len > 0 {
            pad = self.first_record_padding_len(
                pad,
                prefix_len,
                salt_prefix_len,
                payload_len,
            );
        }
        pad.min(0xffff)
    }

    fn write_target(&self, seq: u32, frame_len: usize) -> usize {
        if frame_len > 0x05b3 {
            return frame_len.min(0xffff);
        }
        let mut target = if seq < self.write_first {
            self.write_seq[seq as usize]
        } else {
            let idx = (self.ns.prf32(
                v6_label::WRITE_TARGET,
                seq,
                frame_len as u32,
            ) % 8) as usize;
            self.write_buckets[idx]
        };
        if self.write_policy == 2 {
            let raw =
                self.ns.prf32(v6_label::WRITE_JITTER_V, seq, 0) as usize;
            let jitter = raw % (self.write_jitter * 2 + 1);
            target = (target + jitter)
                .saturating_sub(self.write_jitter)
                .max(1);
        }
        let spread = V6_MAX_EXTRA_PADDING
            .min(frame_len * self.write_jitter_pct / 100);
        if self.ns.prf32(v6_label::WRITE_TARGET, seq, spread as u32) & 1
            == 0
        {
            target = if target + spread <= 0xffff {
                target + spread
            } else {
                0xffff
            };
        } else if target > spread >> 1 {
            target -= spread >> 1;
        }
        while frame_len > target {
            let idx = (self.ns.prf32(
                v6_label::WRITE_NEXT,
                seq,
                target as u32,
            ) % 8) as usize;
            let mut next = self.write_buckets[idx];
            if next <= target {
                next = target + self.pad_max;
                if next > 0xffff {
                    return 0xffff;
                }
            }
            target = next;
        }
        target
    }

    fn first_record_padding_len(
        &self,
        pad: usize,
        prefix_len: usize,
        salt_prefix_len: usize,
        payload_len: usize,
    ) -> usize {
        let overhead = salt_prefix_len + prefix_len + pad;
        let threshold_input =
            payload_len + if payload_len == 0 { 0x27 } else { 0x37 };
        let threshold = ((threshold_input * 25 + 0x4a) / 75).max(0xc0);
        if overhead >= threshold {
            return pad;
        }
        let mut target_pad = threshold - salt_prefix_len - prefix_len;
        let max_pad = self.pad_max + V6_MAX_EXTRA_PADDING;
        if max_pad <= target_pad {
            target_pad = max_pad;
        }
        if target_pad > 0xfffe {
            return pad;
        }
        target_pad
    }

    /// 确定性整形填充字节（prefix 与 padding 同 seq 同源）。
    fn fill_padding(&self, seq: u32, out: &mut [u8]) {
        if out.is_empty() {
            return;
        }
        self.ns.prf_bytes(v6_label::PADDING, seq, out);
        match self.generator {
            0 => {
                let bit_count = v6_pick(
                    self.ns.prf32(v6_label::BIT_PERCENT, seq, 0),
                    self.bit_min as usize,
                    self.bit_max as usize,
                );
                let scaled = bit_count * 8;
                let rotate = if scaled <= 0x31 {
                    1
                } else if scaled <= 0x02ed {
                    (scaled + 0x32) / 100
                } else {
                    7
                };
                let row = rotate.max(1);
                for (i, value) in out.iter_mut().enumerate() {
                    let v = *value;
                    let raw = v.wrapping_add(i as u8);
                    let table =
                        V6_BIT_TABLE[row * 16 + ((raw ^ v) & 0x0f) as usize];
                    *value =
                        table.rotate_left(((raw ^ (v >> 4)) & 7) as u32);
                }
            }
            1 => {
                let (g1, g2, g3) = (self.g[0], self.g[1], self.g[2]);
                for (i, value) in out.iter_mut().enumerate() {
                    let v = *value;
                    let bucket = (v as usize) % (g1 + g2 + g3);
                    *value = if bucket < g1 {
                        v6_pick(v.wrapping_add(i as u8) as u32, 0x20, 0x7e)
                            as u8
                    } else if bucket < g1 + g2 {
                        v6_pick((v ^ i as u8) as u32, 0x80, 0xbf) as u8
                    } else {
                        v6_pick(
                            v.wrapping_add((i * 7) as u8) as u32,
                            0xc0,
                            0xff,
                        ) as u8
                    };
                }
            }
            2 => {
                for (i, value) in out.iter_mut().enumerate() {
                    let v = *value;
                    let low =
                        ((v & 0x0f) as usize + self.g[3] + (i & 1)) % 10;
                    let high = (v as usize + ((i & 3) << 4) + 0x30) & 0xf0;
                    *value = (high | low) as u8;
                }
            }
            _ => {
                let mut motif = [0u8; 32];
                self.ns.prf_bytes(v6_label::MOTIF, seq, &mut motif);
                let motif_len = if self.g[4] * 4 == 0 {
                    4
                } else {
                    self.g[4] * 4
                };
                let period = self.g[5].max(5);
                for (i, value) in out.iter_mut().enumerate() {
                    let block_off = i % period;
                    if block_off < period - 3 {
                        *value = ((self.g[4] + 3) * i) as u8
                            ^ motif[(i % motif_len) % motif.len()];
                    } else if block_off < period - 1 {
                        *value = 0x30 | (*value % 10);
                    }
                }
            }
        }
    }

    /// salt 打散置换（前向 Fisher-Yates，多轮 domain 递增）。
    fn salt_perm(&self, len: usize) -> Vec<u8> {
        let mut perm: Vec<u8> = (0..len).map(|i| i as u8).collect();
        if len == 0 {
            return perm;
        }
        let rounds = self.mix_rounds_handshake.max(1);
        for round in 0..rounds {
            let domain = V6_DOMAIN_MIX_HANDSHAKE + round;
            for i in 0..len {
                let raw = {
                    let x = (i as u64)
                        .wrapping_mul(V6_COEF_B)
                        .wrapping_add(V6_ADD_B)
                        ^ (self.ns.salt ^ V6_SALT_NS_XOR)
                        ^ (domain as u64)
                            .wrapping_mul(V6_COEF_A)
                            .wrapping_add(V6_ADD_A);
                    let y = v6_mix64(x);
                    (y ^ (y >> 32)) as u32
                };
                let j = i + (raw as usize) % (len - i);
                perm.swap(i, j);
            }
        }
        perm
    }

    fn salt_mask(&self, index: usize) -> u8 {
        let prf = v6_prf32_fold(
            self.ns.salt,
            v6_label::MOTIF,
            V6_DOMAIN_MIX_HANDSHAKE as u64,
            index as u64,
        );
        (index as u8)
            .wrapping_mul(self.mix_stride_handshake as u8)
            ^ (prf as u8)
    }

    /// 把 salt 散入已填整形填充的 block（原地）。
    fn scatter_salt(&self, salt: &[u8; SALT_LEN], block: &mut [u8]) {
        let perm = self.salt_perm(block.len());
        for (i, &byte) in salt.iter().enumerate() {
            block[perm[i] as usize] = self.salt_mask(i) ^ byte;
        }
    }

    fn extract_salt(&self, block: &[u8]) -> [u8; SALT_LEN] {
        let perm = self.salt_perm(block.len());
        let mut salt = [0u8; SALT_LEN];
        for (i, byte) in salt.iter_mut().enumerate() {
            *byte = self.salt_mask(i) ^ block[perm[i] as usize];
        }
        salt
    }

    /// padding 与 payload 密文互换（自逆；n=min 两长）。
    fn mix(&self, seq: u32, padding: &mut [u8], cipher: &mut [u8]) {
        let n = padding.len().min(cipher.len());
        if n == 0 {
            return;
        }
        for round in 0..self.mix_rounds {
            match self.mix_mode {
                0 => {
                    let stride =
                        (self.mix_stride + (round % 3) as usize).max(1);
                    Self::mix_stride(
                        padding,
                        cipher,
                        n,
                        stride,
                        self.mix_offset_base % stride,
                    );
                }
                1 => {
                    let block = self.mix_block;
                    let mut off = (round & 1) as usize * block;
                    while off + block <= n {
                        for i in off..off + block {
                            std::mem::swap(&mut padding[i], &mut cipher[i]);
                        }
                        off += block * 2;
                    }
                }
                _ => {
                    let stride =
                        (self.mix_stride + (round % 3) as usize).max(1);
                    let off = ((self.ns.prf32(
                        v6_label::MIX_OFFSET,
                        seq,
                        round,
                    ) as usize)
                        + self.mix_offset_base)
                        % stride;
                    Self::mix_stride(padding, cipher, n, stride, off);
                }
            }
        }
    }

    fn mix_stride(
        padding: &mut [u8],
        cipher: &mut [u8],
        n: usize,
        stride: usize,
        start: usize,
    ) {
        if stride == 1 {
            for i in 0..n {
                std::mem::swap(&mut padding[i], &mut cipher[i]);
            }
            return;
        }
        let mut off = start;
        while off < n {
            std::mem::swap(&mut padding[off], &mut cipher[off]);
            off += stride;
        }
    }
}

// --- v6 记录层编解码 ---

fn v6_header(pad_len: usize, payload_len: usize) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0] = 0x04;
    header[3..5].copy_from_slice(&(pad_len as u16).to_be_bytes());
    header[5..7].copy_from_slice(&(payload_len as u16).to_be_bytes());
    header
}

fn v6_parse_header(
    header: &[u8],
    strict: bool,
) -> Result<(usize, usize), String> {
    if header[0] != 0x04 || (strict && (header[1] != 0 || header[2] != 0))
    {
        return Err(format!("snell v6 记录头不符：{:02x?}", &header[..7]));
    }
    Ok((
        u16::from_be_bytes([header[3], header[4]]) as usize,
        u16::from_be_bytes([header[5], header[6]]) as usize,
    ))
}

fn v6_cipher(psk: &[u8], salt: &[u8]) -> Result<Aes128Gcm, String> {
    let key = derive_key(psk, salt)?;
    Ok(Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(&key)))
}

fn seal_with_aad(
    cipher: &Aes128Gcm,
    counter: &mut u64,
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; TAG_LEN] {
    let nonce = nonce_bytes(*counter);
    *counter += 1;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad, buf)
        .expect("AES-GCM seal");
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&tag);
    out
}

fn open_with_aad(
    cipher: &Aes128Gcm,
    counter: &mut u64,
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8],
) -> Result<(), String> {
    let nonce = nonce_bytes(*counter);
    *counter += 1;
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            aad,
            buf,
            aes_gcm::Tag::from_slice(tag),
        )
        .map_err(|_| {
            "snell v6 AEAD 解密失败（psk/mode 不符或线格式不符）"
                .to_string()
        })
}

struct V6ShapedEncoder {
    profile: Arc<V6Profile>,
    cipher: Aes128Gcm,
    salt: [u8; SALT_LEN],
    salt_sent: bool,
    counter: u64,
    seq: u32,
    chunk_size: usize,
    last_write_unix: i64,
}

impl V6ShapedEncoder {
    fn new(psk: &[u8], profile: Arc<V6Profile>) -> Result<Self, String> {
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&crate::random_bytes(SALT_LEN));
        Ok(Self {
            cipher: v6_cipher(psk, &salt)?,
            profile,
            salt,
            salt_sent: false,
            counter: 0,
            seq: 0,
            chunk_size: 0,
            last_write_unix: 0,
        })
    }

    /// 推进 chunk 调度并返回本记录 payload 上限（空闲
    /// 超过 profile 秒数重置到初始大小；秒粒度）。
    fn payload_limit(&mut self, now_unix: i64) -> usize {
        if self.last_write_unix == 0
            || now_unix - self.last_write_unix
                > self.profile.idle_reset_sec
        {
            self.chunk_size = self.profile.chunk_initial;
        }
        if self.chunk_size == 0 {
            self.chunk_size = self.profile.chunk_initial;
        }
        let mut limit = self
            .profile
            .chunk_payload_limit(self.seq, self.chunk_size);
        if self.seq == 0 {
            limit = limit.min(self.profile.first_record_cap);
        }
        self.chunk_size = self.profile.next_chunk_size(self.chunk_size);
        self.last_write_unix = now_unix;
        limit.clamp(1, V6_MAX_PAYLOAD)
    }

    fn append_record(&mut self, out: &mut Vec<u8>, payload: &[u8]) {
        let profile = Arc::clone(&self.profile);
        let prefix_len = profile.record_prefix_len(self.seq);
        let (salt_block_len, salt_prefix_len) = if self.salt_sent {
            (0, 0)
        } else {
            (
                profile.salt_block_len,
                profile.salt_block_len - SALT_LEN,
            )
        };
        let pad_len = profile.padding_len(
            self.seq,
            payload.len(),
            prefix_len,
            salt_prefix_len,
            salt_block_len,
        );
        let cipher_len = if payload.is_empty() {
            0
        } else {
            payload.len() + TAG_LEN
        };
        let start = out.len();
        out.resize(
            start
                + salt_block_len
                + prefix_len
                + HEADER_LEN
                + TAG_LEN
                + pad_len
                + cipher_len,
            0,
        );
        let record = &mut out[start..];
        if salt_block_len > 0 {
            profile.fill_padding(u32::MAX, &mut record[..salt_block_len]);
            let salt = self.salt;
            profile.scatter_salt(&salt, &mut record[..salt_block_len]);
            self.salt_sent = true;
        }
        let mut off = salt_block_len;
        profile.fill_padding(self.seq, &mut record[off..off + prefix_len]);
        off += prefix_len;
        // header seal：AAD=prefix。prefix 与 header 区不重叠，
        // 先拷贝 prefix 避免借用冲突（<=128B）。
        let prefix: Vec<u8> = record[off - prefix_len..off].to_vec();
        record[off..off + HEADER_LEN]
            .copy_from_slice(&v6_header(pad_len, payload.len()));
        let tag = seal_with_aad(
            &self.cipher,
            &mut self.counter,
            &prefix,
            &mut record[off..off + HEADER_LEN],
        );
        record[off + HEADER_LEN..off + HEADER_LEN + TAG_LEN]
            .copy_from_slice(&tag);
        off += HEADER_LEN + TAG_LEN;
        profile.fill_padding(self.seq, &mut record[off..off + pad_len]);
        let pad_off = off;
        off += pad_len;
        if !payload.is_empty() {
            record[off..off + payload.len()].copy_from_slice(payload);
            // payload seal：AAD=padding（mix 前原值）。
            let padding: Vec<u8> =
                record[pad_off..pad_off + pad_len].to_vec();
            let tag = seal_with_aad(
                &self.cipher,
                &mut self.counter,
                &padding,
                &mut record[off..off + payload.len()],
            );
            record[off + payload.len()..off + cipher_len]
                .copy_from_slice(&tag);
            let (head, cipher) = record.split_at_mut(off);
            profile.mix(
                self.seq,
                &mut head[pad_off..pad_off + pad_len],
                cipher,
            );
        }
        self.seq = self.seq.wrapping_add(1);
    }

    /// 单记录发一整包（UDP 数据报）：推进 chunk 调度
    /// 但不按上限切分，payload 须 <=0xFFFF。
    fn encode_packet(&mut self, payload: &[u8]) -> Vec<u8> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let _ = self.payload_limit(now);
        let mut out = Vec::new();
        self.append_record(&mut out, payload);
        out
    }

    fn encode(&mut self, payload: &[u8]) -> Vec<u8> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut out = Vec::new();
        if payload.is_empty() {
            // 零记录同样推进 chunk 调度。
            let _ = self.payload_limit(now);
            self.append_record(&mut out, &[]);
            return out;
        }
        let mut rest = payload;
        while !rest.is_empty() {
            let n = rest.len().min(self.payload_limit(now));
            self.append_record(&mut out, &rest[..n]);
            rest = &rest[n..];
        }
        out
    }
}

struct V6UnshapedEncoder {
    cipher: Aes128Gcm,
    salt: [u8; SALT_LEN],
    salt_sent: bool,
    counter: u64,
}

impl V6UnshapedEncoder {
    fn new(psk: &[u8]) -> Result<Self, String> {
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&crate::random_bytes(SALT_LEN));
        Ok(Self {
            cipher: v6_cipher(psk, &salt)?,
            salt,
            salt_sent: false,
            counter: 0,
        })
    }

    fn encode(&mut self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.salt_sent {
            out.extend_from_slice(&self.salt);
            self.salt_sent = true;
        }
        if payload.is_empty() {
            self.append_record(&mut out, &[]);
            return out;
        }
        for chunk in payload.chunks(V6_MAX_PAYLOAD) {
            self.append_record(&mut out, chunk);
        }
        out
    }

    fn append_record(&mut self, out: &mut Vec<u8>, payload: &[u8]) {
        let start = out.len();
        out.resize(
            start
                + HEADER_LEN
                + TAG_LEN
                + if payload.is_empty() {
                    0
                } else {
                    payload.len() + TAG_LEN
                },
            0,
        );
        out[start..start + HEADER_LEN]
            .copy_from_slice(&v6_header(0, payload.len()));
        let tag = seal_with_aad(
            &self.cipher,
            &mut self.counter,
            &[],
            &mut out[start..start + HEADER_LEN],
        );
        out[start + HEADER_LEN..start + HEADER_LEN + TAG_LEN]
            .copy_from_slice(&tag);
        if !payload.is_empty() {
            let off = start + HEADER_LEN + TAG_LEN;
            out[off..off + payload.len()].copy_from_slice(payload);
            let tag = seal_with_aad(
                &self.cipher,
                &mut self.counter,
                &[],
                &mut out[off..off + payload.len()],
            );
            out[off + payload.len()..].copy_from_slice(&tag);
        }
    }
}

fn v6_raw_encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if payload.is_empty() {
        out.extend_from_slice(&v6_header(0, 0));
        return out;
    }
    for chunk in payload.chunks(V6_MAX_PAYLOAD) {
        out.extend_from_slice(&v6_header(0, chunk.len()));
        out.extend_from_slice(chunk);
    }
    out
}

/// v6 写侧编码器（三 mode）。
enum V6Encoder {
    Shaped(Box<V6ShapedEncoder>),
    Unshaped(Box<V6UnshapedEncoder>),
    Raw,
}

impl V6Encoder {
    fn new(params: &SnellV6Params) -> Result<Self, String> {
        Ok(match params.mode {
            SnellV6Mode::Default => Self::Shaped(Box::new(
                V6ShapedEncoder::new(
                    &params.psk,
                    Arc::new(V6Profile::new(&params.psk)),
                )?,
            )),
            SnellV6Mode::Unshaped => Self::Unshaped(Box::new(
                V6UnshapedEncoder::new(&params.psk)?,
            )),
            SnellV6Mode::UnsafeRaw => Self::Raw,
        })
    }

    fn encode(&mut self, payload: &[u8]) -> Vec<u8> {
        match self {
            Self::Shaped(enc) => enc.encode(payload),
            Self::Unshaped(enc) => enc.encode(payload),
            Self::Raw => v6_raw_encode(payload),
        }
    }

    fn is_raw(&self) -> bool {
        matches!(self, Self::Raw)
    }

    /// UDP 数据报单记录编码（超 0xFFFF 报错，不切分）。
    fn encode_packet(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        if payload.len() > V6_MAX_PAYLOAD {
            return Err(format!(
                "snell v6 UDP 数据报过大：{} > {V6_MAX_PAYLOAD}",
                payload.len()
            ));
        }
        Ok(match self {
            Self::Shaped(enc) => enc.encode_packet(payload),
            Self::Unshaped(enc) => enc.encode(payload),
            Self::Raw => v6_raw_encode(payload),
        })
    }
}

/// v6 读侧增量解码器：任意分片喂入，产出明文 payload
/// 列表（空 Vec = 零记录半关闭信号）。
struct V6Decoder {
    mode: SnellV6Mode,
    psk: Vec<u8>,
    profile: Option<Arc<V6Profile>>,
    cipher: Option<Aes128Gcm>,
    counter: u64,
    seq: u32,
    buf: Vec<u8>,
    pos: usize,
    /// 已解 header、等待记录体：(pad_len, payload_len)。
    pending: Option<(usize, usize)>,
}

impl V6Decoder {
    fn new(params: &SnellV6Params) -> Self {
        Self {
            mode: params.mode,
            psk: params.psk.clone(),
            profile: if params.mode == SnellV6Mode::Default {
                Some(Arc::new(V6Profile::new(&params.psk)))
            } else {
                None
            },
            cipher: None,
            counter: 0,
            seq: 0,
            buf: Vec::new(),
            pos: 0,
            pending: None,
        }
    }

    fn residual_len(&self) -> usize {
        (self.buf.len() - self.pos)
            + if self.pending.is_some() {
                HEADER_LEN + TAG_LEN
            } else {
                0
            }
    }

    fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        if self.pos > 0 && self.pos * 2 >= self.buf.len() {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            let avail = self.buf.len() - self.pos;
            // 首记录前置：default=salt block，unshaped=明文
            // salt，unsafe-raw 无前置。
            if self.mode != SnellV6Mode::UnsafeRaw && self.cipher.is_none()
            {
                let need = match self.mode {
                    SnellV6Mode::Default => {
                        self.profile.as_ref().unwrap().salt_block_len
                    }
                    _ => SALT_LEN,
                };
                if avail < need {
                    break;
                }
                let salt = match self.mode {
                    SnellV6Mode::Default => self
                        .profile
                        .as_ref()
                        .unwrap()
                        .extract_salt(&self.buf[self.pos..self.pos + need]),
                    _ => {
                        let mut salt = [0u8; SALT_LEN];
                        salt.copy_from_slice(
                            &self.buf[self.pos..self.pos + SALT_LEN],
                        );
                        salt
                    }
                };
                self.pos += need;
                self.cipher = Some(v6_cipher(&self.psk, &salt)?);
                continue;
            }
            if self.pending.is_none() {
                let prefix_len = match self.mode {
                    SnellV6Mode::Default => self
                        .profile
                        .as_ref()
                        .unwrap()
                        .record_prefix_len(self.seq),
                    _ => 0,
                };
                let header_wire = match self.mode {
                    SnellV6Mode::UnsafeRaw => HEADER_LEN,
                    _ => HEADER_LEN + TAG_LEN,
                };
                let need = prefix_len + header_wire;
                if avail < need {
                    break;
                }
                let start = self.pos;
                if self.mode != SnellV6Mode::UnsafeRaw {
                    let prefix: Vec<u8> =
                        self.buf[start..start + prefix_len].to_vec();
                    let cipher = self.cipher.as_ref().unwrap();
                    // header 区与 tag 区拆分后原地解密。
                    let (header, tag) = self.buf
                        [start + prefix_len..start + need]
                        .split_at_mut(HEADER_LEN);
                    let tag: Vec<u8> = tag.to_vec();
                    open_with_aad(
                        cipher,
                        &mut self.counter,
                        &prefix,
                        header,
                        &tag,
                    )?;
                }
                let header = &self.buf
                    [start + prefix_len..start + prefix_len + HEADER_LEN];
                let (pad_len, payload_len) = v6_parse_header(
                    header,
                    self.mode != SnellV6Mode::Default,
                )?;
                if self.mode != SnellV6Mode::Default && pad_len != 0 {
                    return Err(format!(
                        "snell v6 mode={} 记录 padLen={pad_len} 非 0",
                        self.mode.as_str()
                    ));
                }
                self.pos += need;
                self.pending = Some((pad_len, payload_len));
                continue;
            }
            let (pad_len, payload_len) = self.pending.unwrap();
            let need = pad_len
                + payload_len
                + if payload_len > 0 && self.mode != SnellV6Mode::UnsafeRaw
                {
                    TAG_LEN
                } else {
                    0
                };
            if avail < need {
                break;
            }
            let start = self.pos;
            if payload_len == 0 {
                // 零记录：丢弃 padding，产出空 payload。
                self.pos += need;
                self.pending = None;
                self.seq = self.seq.wrapping_add(1);
                out.push(Vec::new());
                continue;
            }
            let payload = match self.mode {
                SnellV6Mode::UnsafeRaw => {
                    self.buf[start..start + payload_len].to_vec()
                }
                SnellV6Mode::Unshaped => {
                    let cipher = self.cipher.as_ref().unwrap();
                    let (body, tag) = self.buf[start..start + need]
                        .split_at_mut(payload_len);
                    let tag: Vec<u8> = tag.to_vec();
                    open_with_aad(
                        cipher,
                        &mut self.counter,
                        &[],
                        body,
                        &tag,
                    )?;
                    self.buf[start..start + payload_len].to_vec()
                }
                SnellV6Mode::Default => {
                    let profile = Arc::clone(self.profile.as_ref().unwrap());
                    // 先逆 mix 还原 padding 与密文，再以
                    // 还原的 padding 为 AAD 验 payload。
                    {
                        let (padding, cipher_bytes) =
                            self.buf[start..start + need]
                                .split_at_mut(pad_len);
                        profile.mix(self.seq, padding, cipher_bytes);
                    }
                    let padding: Vec<u8> =
                        self.buf[start..start + pad_len].to_vec();
                    let cipher = self.cipher.as_ref().unwrap();
                    let payload_start = start + pad_len;
                    let (body, tag) = self.buf
                        [payload_start..payload_start + payload_len + TAG_LEN]
                        .split_at_mut(payload_len);
                    let tag: Vec<u8> = tag.to_vec();
                    open_with_aad(
                        cipher,
                        &mut self.counter,
                        &padding,
                        body,
                        &tag,
                    )?;
                    self.buf[payload_start..payload_start + payload_len]
                        .to_vec()
                }
            };
            self.pos += need;
            self.pending = None;
            self.seq = self.seq.wrapping_add(1);
            out.push(payload);
        }
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        Ok(out)
    }
}

/// v6 外层接口：encode_first 产出连接首包，encode 后续
/// 记录，feed 增量解码产出内层明文 payload 列表。
pub trait SnellV6OuterLayer {
    fn mode(&self) -> SnellV6Mode;
    fn encode_first(
        &mut self,
        inner_first_frame: &[u8],
    ) -> Result<Vec<u8>, SnellV6Error>;
    fn encode(
        &mut self,
        inner_frame: &[u8],
    ) -> Result<Vec<u8>, SnellV6Error>;
    fn feed(&mut self, wire: &[u8]) -> Result<Vec<Vec<u8>>, SnellV6Error>;
}

/// v6 外层实现（双向各一份编解码器；线格式见本节头注）。
pub struct V6OuterLayer {
    mode: SnellV6Mode,
    encoder: V6Encoder,
    decoder: V6Decoder,
}

impl V6OuterLayer {
    pub fn new(params: SnellV6Params) -> Result<Self, String> {
        Ok(Self {
            mode: params.mode,
            encoder: V6Encoder::new(&params)?,
            decoder: V6Decoder::new(&params),
        })
    }

    pub fn is_raw(&self) -> bool {
        self.encoder.is_raw()
    }
}

impl SnellV6OuterLayer for V6OuterLayer {
    fn mode(&self) -> SnellV6Mode {
        self.mode
    }
    fn encode_first(
        &mut self,
        frame: &[u8],
    ) -> Result<Vec<u8>, SnellV6Error> {
        self.encode(frame)
    }
    fn encode(&mut self, frame: &[u8]) -> Result<Vec<u8>, SnellV6Error> {
        Ok(self.encoder.encode(frame))
    }
    fn feed(&mut self, wire: &[u8]) -> Result<Vec<Vec<u8>>, SnellV6Error> {
        self.decoder
            .feed(wire)
            .map_err(|_| SnellV6Error { mode: self.mode })
    }
}

/// v6 连接入口校验：只做参数校验（三 mode 均有零记录，
/// reuse 不受限），不构造编码器白跑 Argon2。
fn ensure_connectable(cfg: &NodeConfig) -> Result<(), String> {
    if cfg.snell_version == 6 {
        let _ = SnellV6Params::from_config(cfg)?;
    }
    Ok(())
}


/// obfs=http 首包头（simple-obfs 公开行为，与 ss obfs
/// 同形态）。port 为实际拨号端口（UDP 会话用 udp_port，
/// 此前恒写 cfg.port，udp_port != port 时 Host 头与实际
/// 连接端口不符）。obfs-host/obfs-uri 含 CR/LF/控制符/
/// 空格时拒绝拼头（防头注入，配置面另有同口径校验）。
fn obfs_http_header(
    cfg: &NodeConfig,
    port: u16,
    first_len: usize,
) -> Result<Vec<u8>, String> {
    let host = if cfg.obfs_host.is_empty() {
        "cloudfront.net"
    } else {
        cfg.obfs_host.as_str()
    };
    let uri = if cfg.obfs_uri.is_empty() {
        "/"
    } else {
        cfg.obfs_uri.as_str()
    };
    for (name, value) in [("obfs-host", host), ("obfs-uri", uri)] {
        if value.chars().any(|c| c.is_control() || c == ' ') {
            return Err(format!(
                "snell {name} 含 CR/LF/控制符/空格，拒绝拼入 obfs HTTP 头"
            ));
        }
    }
    // Sec-WebSocket-Key：16 随机字节 base64（自备编码，避免新依赖）。
    let key = base64_encode(&crate::random_bytes(16));
    Ok(format!(
        "GET {uri} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: Mozilla/5.0\r\n\
         Upgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\
         Content-Length: {first_len}\r\n\r\n"
    )
    .into_bytes())
}

/// obfs=http 响应头校验：须以 HTTP/ 开头且每行以 CRLF
/// 结尾（裸 LF / 裸 CR 视为头不符，防响应走私式错位
/// 剥离把协议字节当头吞掉或反之）。
fn validate_obfs_response_head(head: &[u8]) -> Result<(), String> {
    if !head.starts_with(b"HTTP/") {
        return Err(format!(
            "snell obfs http 响应头不符：{}",
            String::from_utf8_lossy(&head[..head.len().min(40)])
        ));
    }
    for (i, &b) in head.iter().enumerate() {
        if b == b'\n' && (i == 0 || head[i - 1] != b'\r') {
            return Err(
                "snell obfs http 响应头含裸 LF（须 CRLF 分行）".into(),
            );
        }
        if b == b'\r' && head.get(i + 1) != Some(&b'\n') {
            return Err(
                "snell obfs http 响应头含裸 CR（须 CRLF 分行）".into(),
            );
        }
    }
    Ok(())
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(raw: &str) -> Option<Vec<u8>> {
    let mut vals: Vec<u8> = Vec::new();
    for c in raw.trim().chars() {
        let v = match c {
            'A'..='Z' => c as u8 - b'A',
            'a'..='z' => c as u8 - b'a' + 26,
            '0'..='9' => c as u8 - b'0' + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            '=' => break,
            c if c.is_whitespace() => continue,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let mut n: u32 = 0;
        for i in 0..4 {
            n = (n << 6) | (*chunk.get(i).unwrap_or(&0) as u32);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// 写侧编解码半部：只持有 encoder（v4/v5 整形帧或 v6
/// 记录层）。与读半部无共享状态，underlying-proxy 链式
/// 建连时读写可真正并发（见 chain::StreamAdapter）。
enum SnellEncoder {
    Frame(FrameEncoder),
    V6(V6Encoder),
}

impl SnellEncoder {
    fn encode(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        Ok(match self {
            Self::Frame(encoder) => encoder.encode(payload),
            Self::V6(encoder) => encoder.encode(payload),
        })
    }

    /// UDP 数据报单帧/单记录编码：v4/v5 上限 0x3FFF、
    /// v6 上限 0xFFFF，超限明确报错不切分（切分会被
    /// 服务端当多个数据报）。
    fn encode_packet(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::Frame(encoder) => {
                if payload.len() > MAX_PAYLOAD {
                    return Err(format!(
                        "snell UDP 数据报过大：{} > {MAX_PAYLOAD}",
                        payload.len()
                    ));
                }
                Ok(encoder.encode(payload))
            }
            Self::V6(encoder) => encoder.encode_packet(payload),
        }
    }
}

/// 读侧编解码半部：只持有 decoder。
enum SnellDecoder {
    Frame(FrameDecoder),
    V6(Box<V6Decoder>),
}

impl SnellDecoder {
    fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        match self {
            Self::Frame(decoder) => decoder.feed(data),
            Self::V6(decoder) => decoder.feed(data),
        }
    }

    /// 解码器未消费残留（reuse 回池断言用）。
    fn residual_len(&self) -> usize {
        match self {
            Self::Frame(decoder) => decoder.residual_len(),
            Self::V6(decoder) => decoder.residual_len(),
        }
    }
}

/// 按配置构造拆分的 (decoder, encoder) 半部。
fn codec_halves(
    cfg: &NodeConfig,
) -> Result<(SnellDecoder, SnellEncoder), String> {
    if cfg.snell_version == 6 {
        let params = SnellV6Params::from_config(cfg)?;
        return Ok((
            SnellDecoder::V6(Box::new(V6Decoder::new(&params))),
            SnellEncoder::V6(V6Encoder::new(&params)?),
        ));
    }
    Ok((
        SnellDecoder::Frame(FrameDecoder::new(cfg.psk.as_bytes())),
        SnellEncoder::Frame(FrameEncoder::new(cfg.psk.as_bytes())?),
    ))
}

/// Snell 流读半部：传输读端 + decoder + obfs 剥离状态 +
/// connect_stream 回复剥离后剩余的初始明文。
pub struct SnellReadHalf {
    read_half: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>,
    decoder: SnellDecoder,
    /// TCP connect 回复懒剥离（UDP 流为已消费状态）。
    reply: ReplyStripper,
    /// obfs=http 时等待剥离响应头。
    obfs_pending: bool,
    obfs_buf: Vec<u8>,
    pending: std::collections::VecDeque<Vec<u8>>,
}

/// Snell 流写半部：传输写端 + encoder。
pub struct SnellWriteHalf {
    write_half: std::pin::Pin<Box<dyn tokio::io::AsyncWrite + Send>>,
    encoder: SnellEncoder,
}

/// 已建立的 snell TCP 流（obfs 头已处理、请求头已发）。
/// 读写半部独立所有，underlying-proxy 链式建连
/// （chain.rs）经 split() 后读写并发、无共锁；
/// 传输半部为 boxed trait object，可注入任意字节流。
pub struct SnellStream {
    read: SnellReadHalf,
    write: SnellWriteHalf,
}

impl SnellStream {
    pub fn split(self) -> (SnellReadHalf, SnellWriteHalf) {
        (self.read, self.write)
    }

    /// reuse 回池前干净断言：无待交付明文、无 obfs 头
    /// 残留、解码器无未消费密文/半帧。任一残留说明对端
    /// 在零帧后又发了数据，该流复用会把旧数据串给下一
    /// 条连接，必须丢弃而非回池。
    fn is_clean_for_reuse(&self) -> bool {
        self.read.pending.is_empty()
            && !self.read.reply.pending
            && self.read.reply.buf.is_empty()
            && !self.read.obfs_pending
            && self.read.obfs_buf.is_empty()
            && self.read.decoder.residual_len() == 0
    }

    async fn read_payloads(
        &mut self,
    ) -> Result<Option<Vec<Vec<u8>>>, String> {
        self.read.read_payloads().await
    }

    async fn write_payload(
        &mut self,
        payload: &[u8],
    ) -> Result<(), String> {
        self.write.write_payload(payload).await
    }

    async fn write_packet_payload(
        &mut self,
        payload: &[u8],
    ) -> Result<(), String> {
        self.write.write_packet_payload(payload).await
    }
}

async fn open_stream(
    cfg: &NodeConfig,
    port: u16,
    first_plaintext: &[u8],
    expect_reply: bool,
) -> Result<SnellStream, String> {
    ensure_connectable(cfg)?;
    let stream = crate::chain::dial_tcp(cfg, &cfg.host, port).await?;
    let (read_half, mut write_half) = tokio::io::split(stream);
    let (decoder, mut encoder) = codec_halves(cfg)?;
    let first = encoder.encode(first_plaintext)?;
    let obfs = cfg.obfs.eq_ignore_ascii_case("http");
    let mut wire = Vec::new();
    if obfs {
        wire.extend_from_slice(&obfs_http_header(cfg, port, first.len())?);
    }
    wire.extend_from_slice(&first);
    write_half
        .write_all(&wire)
        .await
        .map_err(|e| format!("snell 发送请求头失败：{e}"))?;
    Ok(SnellStream {
        read: SnellReadHalf {
            read_half: Box::pin(read_half),
            decoder,
            reply: ReplyStripper::new(expect_reply),
            obfs_pending: obfs,
            obfs_buf: Vec::new(),
            pending: Default::default(),
        },
        write: SnellWriteHalf {
            write_half: Box::pin(write_half),
            encoder,
        },
    })
}

/// TCP connect 回复剥离状态机：官方服务端不主动发
/// tunnel 回复，回复字节随目标首批下行数据捎带（也可能
/// 单独成帧）；error 回复为 [2, code, len, msg] 且可能
/// 跨帧拆分。未收到任何下行数据前不阻塞转发。
struct ReplyStripper {
    pending: bool,
    buf: Vec<u8>,
}

impl ReplyStripper {
    fn new(pending: bool) -> Self {
        Self { pending, buf: Vec::new() }
    }

    fn feed(
        &mut self,
        payloads: Vec<Vec<u8>>,
    ) -> Result<Vec<Vec<u8>>, String> {
        if !self.pending {
            return Ok(payloads);
        }
        let mut out = Vec::new();
        let mut iter = payloads.into_iter();
        for payload in &mut iter {
            if payload.is_empty() {
                // 零帧先于回复到达：目标已半关闭，回复
                // 不会再来（或与零帧同义），按 EOF 交付。
                if self.buf.is_empty() {
                    self.pending = false;
                    out.push(payload);
                    out.extend(iter);
                    return Ok(out);
                }
                return Err(
                    "snell 服务端 error 回复不完整即半关闭".into()
                );
            }
            self.buf.extend_from_slice(&payload);
            match self.buf[0] {
                REPLY_TUNNEL => {
                    let rest = self.buf.split_off(1);
                    self.buf.clear();
                    self.pending = false;
                    if !rest.is_empty() {
                        out.push(rest);
                    }
                    out.extend(iter);
                    return Ok(out);
                }
                REPLY_ERROR => {
                    if self.buf.len() < 3 {
                        continue;
                    }
                    let code = self.buf[1];
                    let msg_len = self.buf[2] as usize;
                    if self.buf.len() < 3 + msg_len {
                        continue;
                    }
                    let msg = String::from_utf8_lossy(
                        &self.buf[3..3 + msg_len],
                    )
                    .into_owned();
                    return Err(format!(
                        "snell 服务端拒绝连接（code={code}）：{msg}"
                    ));
                }
                other => {
                    return Err(format!("snell 回复码未知：{other}"))
                }
            }
        }
        Ok(out)
    }
}

impl SnellReadHalf {
    /// 读一块明文 payload 列表（已剥离 connect 回复）；
    /// Ok(None)=对端关闭。只收到回复字节时继续读。
    async fn read_payloads(
        &mut self,
    ) -> Result<Option<Vec<Vec<u8>>>, String> {
        loop {
            match self.read_raw_payloads().await? {
                None => return Ok(None),
                Some(payloads) => {
                    let out = self.reply.feed(payloads)?;
                    if !out.is_empty() {
                        return Ok(Some(out));
                    }
                }
            }
        }
    }

    async fn read_raw_payloads(
        &mut self,
    ) -> Result<Option<Vec<Vec<u8>>>, String> {
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = self
                .read_half
                .read(&mut buf)
                .await
                .map_err(|e| format!("snell 读取失败：{e}"))?;
            if n == 0 {
                return Ok(None);
            }
            let data = &buf[..n];
            if self.obfs_pending {
                self.obfs_buf.extend_from_slice(data);
                let Some(pos) =
                    find_subslice(&self.obfs_buf, b"\r\n\r\n")
                else {
                    if self.obfs_buf.len() > 64 * 1024 {
                        return Err("snell obfs http 响应头过大".into());
                    }
                    continue;
                };
                validate_obfs_response_head(&self.obfs_buf[..pos])?;
                let rest = self.obfs_buf.split_off(pos + 4);
                self.obfs_buf.clear();
                self.obfs_pending = false;
                if rest.is_empty() {
                    continue;
                }
                let payloads = self.decoder.feed(&rest)?;
                if !payloads.is_empty() {
                    return Ok(Some(payloads));
                }
                continue;
            }
            let payloads = self.decoder.feed(data)?;
            if !payloads.is_empty() {
                return Ok(Some(payloads));
            }
        }
    }
}

impl SnellWriteHalf {
    async fn write_payload(
        &mut self,
        payload: &[u8],
    ) -> Result<(), String> {
        // 空 payload = 零帧/零记录半关闭（v4/v5 与 v6
        // 三 mode 均有此信号，含 unsafe-raw 明文头零记录）。
        let wire = self.encoder.encode(payload)?;
        self.write_half
            .write_all(&wire)
            .await
            .map_err(|e| format!("snell 发送失败：{e}"))
    }

    async fn write_packet_payload(
        &mut self,
        payload: &[u8],
    ) -> Result<(), String> {
        let wire = self.encoder.encode_packet(payload)?;
        self.write_half
            .write_all(&wire)
            .await
            .map_err(|e| format!("snell 发送失败：{e}"))
    }

    /// 直接半关闭传输写端（非 reuse 时的 FIN）。
    async fn shutdown_transport(&mut self) -> Result<(), String> {
        use tokio::io::AsyncWriteExt as _;
        self.write_half
            .shutdown()
            .await
            .map_err(|e| format!("snell 半关闭失败：{e}"))
    }
}

impl crate::chain::ChunkReadHalf for SnellReadHalf {
    fn read_chunk(
        &mut self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Option<bytes::Bytes>, String>,
                > + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            if let Some(data) = self.pending.pop_front() {
                if data.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(bytes::Bytes::from(data)));
            }
            match self.read_payloads().await? {
                None => Ok(None),
                Some(payloads) => {
                    let mut iter = payloads.into_iter();
                    let first = iter.next().unwrap_or_default();
                    self.pending.extend(iter);
                    if first.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(bytes::Bytes::from(first)))
                    }
                }
            }
        })
    }
}

impl crate::chain::ChunkWriteHalf for SnellWriteHalf {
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
        Box::pin(async move { self.write_payload(data).await })
    }
    fn close_write(
        &mut self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = ()> + Send + '_>,
    > {
        Box::pin(async move {
            let _ = self.write_payload(&[]).await;
        })
    }
}

/// 经 Snell 节点建连到目标（underlying-proxy 前置用）。
/// 不等 tunnel 回复：官方服务端回复随首批下行数据
/// 捎带，等回复会与客户端先说话的协议死锁；回复由
/// 读半部懒剥离，error 回复在首次读时以 Err 呈现。
pub async fn connect_stream(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<SnellStream, String> {
    let cmd = if cfg.reuse { CMD_CONNECT_V2 } else { CMD_CONNECT };
    let header = request_header(
        cmd,
        cfg.userkey.as_bytes(),
        Some((target_host, target_port)),
    )?;
    open_stream(cfg, cfg.port, &header, true).await
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

/// reuse 连接池：connect-v2 干净关闭（双向零帧）后流回池，
/// 下次同节点连接直接在池内流上发新请求头（60s 空闲过期，
/// 每节点上限 8 条）。QUIC Proxy Mode 仍未实现（规范未公开
/// 可复现细节），QUIC 流量走 UDP-over-TCP。
fn reuse_pool() -> &'static std::sync::Mutex<
    std::collections::HashMap<String, Vec<(SnellStream, std::time::Instant)>>,
> {
    static POOL: std::sync::OnceLock<std::sync::Mutex<
        std::collections::HashMap<
            String, Vec<(SnellStream, std::time::Instant)>>,
    >> = std::sync::OnceLock::new();
    POOL.get_or_init(|| std::sync::Mutex::new(Default::default()))
}

fn pool_key(cfg: &NodeConfig) -> String {
    // 池 key 哈希全部相关配置：此前只含 host/port/psk
    // 长度/shadow 明文，同长度不同 psk、version/mode、
    // obfs/obfs-host/obfs-uri、underlying 前置链不同都会
    // 串话复用错流（且 shadow 密码明文进 key）。现对完整
    // NodeConfig 的 Debug 表示（递归含 underlying 与全部
    // 字段）做 SHA-256，key 只存哈希、不含任何明文凭据；
    // 无关字段不同至多少命中一次池，不会串话。
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(format!("{cfg:?}").as_bytes());
    let mut key = String::with_capacity(64);
    for byte in digest {
        key.push_str(&format!("{byte:02x}"));
    }
    key
}

fn pool_take(cfg: &NodeConfig) -> Option<SnellStream> {
    let mut pool = reuse_pool().lock().ok()?;
    let key = pool_key(cfg);
    let entries = pool.get_mut(&key)?;
    let mut taken = None;
    while let Some((stream, at)) = entries.pop() {
        if at.elapsed() < std::time::Duration::from_secs(60) {
            taken = Some(stream);
            break;
        }
    }
    // 空条目连 key 一起回收，避免节点变更后 key 无界累积。
    if pool.get(&key).is_some_and(|e| e.is_empty()) {
        pool.remove(&key);
    }
    taken
}

fn pool_put(cfg: &NodeConfig, stream: SnellStream) {
    // 回池断言无残留：debug 构建直接断言暴露逻辑错误，
    // release 构建丢弃该流（drop 关连接）绝不串话复用。
    debug_assert!(
        stream.is_clean_for_reuse(),
        "snell reuse 回池流有残留数据，不得复用"
    );
    if !stream.is_clean_for_reuse() {
        return;
    }
    if let Ok(mut pool) = reuse_pool().lock() {
        // 总量上限 32 条（每节点 8 条）：多节点轮换时池不无界
        // 占用连接与缓冲；入池时顺带清过期条目。
        const MAX_POOL_TOTAL: usize = 32;
        let now = std::time::Instant::now();
        pool.retain(|_, entries| {
            entries.retain(|(_, at)| {
                now.duration_since(*at)
                    < std::time::Duration::from_secs(60)
            });
            !entries.is_empty()
        });
        let total: usize = pool.values().map(|e| e.len()).sum();
        if total >= MAX_POOL_TOTAL {
            return;
        }
        let entries = pool.entry(pool_key(cfg)).or_default();
        if entries.len() < 8 {
            entries.push((stream, now));
        }
    }
}

/// TCP 连接任务：请求头 -> 立即 Connected -> 双向转发
/// （tunnel/error 回复懒剥离，见 ReplyStripper）。
/// reuse=true 用 connect-v2 命令、半关闭发零帧并入连接池。
pub async fn run_tcp(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<StreamCmd>,
) {
    let result = async {
        let cmd = if cfg.reuse { CMD_CONNECT_V2 } else { CMD_CONNECT };
        let header = request_header(
            cmd,
            cfg.userkey.as_bytes(),
            Some((&target_host, target_port)),
        )?;
        let mut stream = if cfg.reuse {
            match pool_take(&cfg) {
                Some(mut pooled) => {
                    pooled.read.reply = ReplyStripper::new(true);
                    match pooled.write_payload(&header).await {
                        Ok(()) => pooled,
                        Err(_) => {
                            open_stream(&cfg, cfg.port, &header, true)
                                .await?
                        }
                    }
                }
                None => {
                    open_stream(&cfg, cfg.port, &header, true).await?
                }
            }
        } else {
            open_stream(&cfg, cfg.port, &header, true).await?
        };
        // 不等 tunnel 回复（官方服务端随首批下行捎带）：
        // 立即 Connected 让上层先发数据，回复懒剥离；
        // error 回复在转发读侧以 Error 事件呈现。
        sink(conn_id, Event::Connected);
        let mut write_closed = false;
        loop {
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(StreamCmd::Data(data)) => {
                            if !write_closed {
                                // 批量合并已就绪块为一次 write_payload
                                // （编码器内部按 MAX_PAYLOAD 分帧，
                                // 线格式不变；减少 AEAD 帧与写次数）。
                                // 此前本泵不发 Writable，队列满时
                                // Swift 侧会一直等——现补齐背压信号。
                                let mut merged = data;
                                let mut deferred: Option<StreamCmd> =
                                    None;
                                while merged.len() < 256 * 1024 {
                                    match rx.try_recv() {
                                        Ok(StreamCmd::Data(extra)) => {
                                            merged.extend_from_slice(
                                                &extra,
                                            );
                                        }
                                        Ok(other) => {
                                            deferred = Some(other);
                                            break;
                                        }
                                        Err(_) => break,
                                    }
                                }
                                stream.write_payload(&merged).await?;
                                if rx.is_empty() {
                                    sink(conn_id, Event::Writable);
                                }
                                match deferred {
                                    Some(StreamCmd::CloseWrite) => {
                                        write_closed = true;
                                        if cfg.reuse {
                                            let _ = stream
                                                .write_payload(&[])
                                                .await;
                                        } else {
                                            let _ = stream
                                                .write
                                                .shutdown_transport()
                                                .await;
                                        }
                                    }
                                    Some(StreamCmd::Cancel) => {
                                        return Ok(());
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Some(StreamCmd::CloseWrite) => {
                            if !write_closed {
                                write_closed = true;
                                if cfg.reuse {
                                    let _ = stream.write_payload(&[]).await;
                                } else {
                                    let _ = stream.write.shutdown_transport().await;
                                }
                            }
                        }
                        Some(StreamCmd::Cancel) | None => return Ok(()),
                    }
                }
                payloads = stream.read_payloads() => {
                    match payloads? {
                        None => {
                            sink(conn_id, Event::Closed);
                            return Ok(());
                        }
                        Some(list) => {
                            let mut iter = list.into_iter().peekable();
                            while let Some(payload) = iter.next() {
                                if payload.is_empty() {
                                    // 零帧 = 对端半关闭（reuse 语义）；
                                    // 本端也已半关闭且零帧后无尾随
                                    // payload 时流才干净回池（尾随
                                    // 数据说明对端未按 reuse 语义
                                    // 收尾，丢弃不复用）。
                                    sink(conn_id, Event::Closed);
                                    if cfg.reuse
                                        && write_closed
                                        && iter.peek().is_none()
                                    {
                                        pool_put(&cfg, stream);
                                    }
                                    return Ok(());
                                }
                                sink(conn_id, Event::Data(bytes::Bytes::from(payload)));
                            }
                        }
                    }
                }
            }
        }
    }
    .await;
    if let Err(e) = result {
        sink(conn_id, Event::Error(e));
    }
}

/// UDP 首包 tunnel 回复剥离：一记录一数据报，服务端
/// 在首个响应数据报前发单独 tunnel 回复记录 [0]
/// （也容忍与首数据报同记录 [0, 4/6, ...]）。其后每
/// 记录即一数据报，按 parse_udp_response 解析。
struct UdpReplyStripper {
    reply_pending: bool,
}

impl UdpReplyStripper {
    fn new() -> Self {
        Self { reply_pending: true }
    }

    /// 喂入一个明文记录 payload，产出数据报 payload 列表。
    fn feed(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        if payload.is_empty() {
            return Ok(Vec::new());
        }
        let mut rest = payload;
        if self.reply_pending {
            if rest[0] == REPLY_TUNNEL {
                rest = &rest[1..];
                if rest.is_empty() {
                    self.reply_pending = false;
                    return Ok(Vec::new());
                }
            }
            self.reply_pending = false;
        }
        match parse_udp_response(rest)? {
            Some((_host, _port, data, _used)) => Ok(vec![data]),
            None => Err("snell UDP 响应地址头不完整".into()),
        }
    }
}

/// UDP-over-TCP 会话任务：cmd=6 建流，数据报逐个帧明文。
/// v5 QUIC Proxy Mode 未实现：QUIC 流量同样走 UDP-over-TCP
/// 数据报（功能可达，性能/形态与 Surge 原生不同，见 README）。
pub async fn run_udp(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    let result = async {
        let header =
            request_header(CMD_UDP, cfg.userkey.as_bytes(), None)?;
        let port = if cfg.udp_port != 0 { cfg.udp_port } else { cfg.port };
        let mut stream = open_stream(&cfg, port, &header, false).await?;
        sink(conn_id, Event::Connected);
        let mut stripper = UdpReplyStripper::new();
        loop {
            tokio::select! {
                payload = rx.recv() => {
                    match payload {
                        Some(data) => {
                            let packet =
                                udp_request(&target_host, target_port, &data)?;
                            stream.write_packet_payload(&packet).await?;
                        }
                        None => return Ok(()),
                    }
                }
                payloads = stream.read_payloads() => {
                    match payloads? {
                        None => {
                            sink(conn_id, Event::Error(
                                "snell UDP 流被服务端关闭".into()));
                            return Ok(());
                        }
                        Some(list) => {
                            for payload in list {
                                for data in stripper.feed(&payload)? {
                                    sink(
                                        conn_id,
                                        Event::UdpData(
                                            bytes::Bytes::from(data),
                                        ),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    .await;
    if let Err(e) = result {
        sink(conn_id, Event::Error(e));
    }
}

pub type SharedSink = Arc<dyn Fn(u64, Event) + Send + Sync>;


#[cfg(test)]
mod v6_tests {
    use super::*;

    fn v6_cfg(mode: &str, psk: &str, obfs: &str) -> NodeConfig {
        let json = format!(
            r#"{{"protocol":"snell","host":"127.0.0.1","port":8443,
                "psk":"{psk}","snell_version":6,"mode":"{mode}",
                "obfs":"{obfs}"}}"#
        );
        // NodeConfig::parse 会先做配置面校验；短 PSK 等用例需绕过
        // 其上限检查之外的路径，故直接反序列化构造。
        serde_json::from_str(&json).expect("cfg json")
    }

    #[test]
    fn v6_mode_parse() {
        assert_eq!(SnellV6Mode::parse("").unwrap(), SnellV6Mode::Default);
        assert_eq!(
            SnellV6Mode::parse("DEFAULT").unwrap(),
            SnellV6Mode::Default
        );
        assert_eq!(
            SnellV6Mode::parse("unshaped").unwrap(),
            SnellV6Mode::Unshaped
        );
        assert_eq!(
            SnellV6Mode::parse(" unsafe-raw ").unwrap(),
            SnellV6Mode::UnsafeRaw
        );
        assert!(SnellV6Mode::parse("shaped").is_err());
        for mode in [
            SnellV6Mode::Default,
            SnellV6Mode::Unshaped,
            SnellV6Mode::UnsafeRaw,
        ] {
            assert!(mode.missing_spec().is_empty());
            assert_eq!(SnellV6Mode::parse(mode.as_str()).unwrap(), mode);
        }
    }

    #[test]
    fn v6_params_validation() {
        let ok = SnellV6Params::from_config(&v6_cfg(
            "unshaped",
            "placeholder-psk-16",
            "",
        ))
        .unwrap();
        assert_eq!(ok.mode, SnellV6Mode::Unshaped);
        assert_eq!(ok.psk.len(), 18);
        // PSK 下限 12 字节（config 面此前只查上限）。
        let short = SnellV6Params::from_config(&v6_cfg("default", "short", ""));
        assert!(short.unwrap_err().contains("12-255"));
        let long_psk = "x".repeat(256);
        let long =
            SnellV6Params::from_config(&v6_cfg("default", &long_psk, ""));
        assert!(long.unwrap_err().contains("12-255"));
        // obfs 必须关。
        let obfs = SnellV6Params::from_config(&v6_cfg(
            "default",
            "placeholder-psk-16",
            "http",
        ));
        assert!(obfs.unwrap_err().contains("不支持 obfs"));
        assert!(SnellV6Params::from_config(&v6_cfg(
            "default",
            "placeholder-psk-16",
            "off"
        ))
        .is_ok());
        // Debug 不泄漏 PSK。
        let dbg = format!("{:?}", ok);
        assert!(!dbg.contains("placeholder"), "{dbg}");
        assert!(dbg.contains("redacted"), "{dbg}");
    }

    #[test]
    fn v6_default_shaped_roundtrip() {
        // default 整形层往返：salt block + prefix AAD +
        // padding AAD + mix，逐字节喂入；大 payload 跨
        // 多记录（chunk 调度分片）重组一致；零记录产出
        // 空 payload 且其后记录 nonce/seq 继续对齐。
        let params = SnellV6Params::from_config(&v6_cfg(
            "default", "placeholder-psk-16", "",
        )).unwrap();
        let profile = V6Profile::new(&params.psk);
        assert!(profile.salt_block_len > SALT_LEN);
        assert!(profile.salt_block_len <= SALT_LEN + 0x80);
        let mut client = V6OuterLayer::new(params.clone()).unwrap();
        let mut server = V6OuterLayer::new(params).unwrap();
        let wire = client.encode_first(b"request-header").unwrap();
        // 首记录至少含 salt block + prefix + sealed header。
        assert!(wire.len() > profile.salt_block_len + HEADER_LEN + TAG_LEN);
        let mut out = Vec::new();
        for byte in &wire { out.extend(server.feed(&[*byte]).unwrap()); }
        assert_eq!(out.concat(), b"request-header".to_vec());
        // 大 payload + 零记录 + 后续记录。
        let big = vec![0x5au8; 200_000];
        let mut wire = client.encode(&big).unwrap();
        wire.extend(client.encode(&[]).unwrap());
        wire.extend(client.encode(b"after-zero").unwrap());
        let mut got = Vec::new();
        let mut zeros = 0;
        for chunk in wire.chunks(997) {
            for payload in server.feed(chunk).unwrap() {
                if payload.is_empty() { zeros += 1; } else { got.extend(payload); }
            }
        }
        assert_eq!(zeros, 1);
        let mut expect = big.clone();
        expect.extend_from_slice(b"after-zero");
        assert_eq!(got, expect);
        // 反方向（服务端 salt block 独立）。
        let wire2 = server.encode(b"reply").unwrap();
        assert_eq!(client.feed(&wire2).unwrap().concat(), b"reply".to_vec());
        let cfg = v6_cfg("default", "placeholder-psk-16", "");
        assert!(ensure_connectable(&cfg).is_ok());
    }

    #[test]
    fn v6_default_many_psks_roundtrip() {
        // 多 PSK 覆盖 generator/mix/chunk/write 分支组合：
        // 每 PSK 双向往返 + 零记录，profile 派生确定性。
        let mut generators = std::collections::HashSet::new();
        let mut mix_modes = std::collections::HashSet::new();
        for i in 0..24 {
            let psk = format!("orbit-v6-test-psk-{i:02}-abcdef");
            let profile = V6Profile::new(psk.as_bytes());
            generators.insert(profile.generator);
            mix_modes.insert(profile.mix_mode);
            let params = SnellV6Params::from_config(&v6_cfg(
                "default", &psk, "",
            )).unwrap();
            let mut a = V6OuterLayer::new(params.clone()).unwrap();
            let mut b = V6OuterLayer::new(params).unwrap();
            let payload = vec![i as u8; 3000 + i * 137];
            let mut wire = a.encode(&payload).unwrap();
            wire.extend(a.encode(&[]).unwrap());
            let mut got = Vec::new();
            let mut zeros = 0;
            for part in wire.chunks(613) {
                for pl in b.feed(part).unwrap() {
                    if pl.is_empty() { zeros += 1; } else { got.extend(pl); }
                }
            }
            assert_eq!(got, payload, "psk {i}");
            assert_eq!(zeros, 1, "psk {i}");
            let back = b.encode(b"pong").unwrap();
            assert_eq!(a.feed(&back).unwrap().concat(), b"pong".to_vec());
        }
        // 24 个 PSK 应覆盖多个 generator 与 mix 分支
        // （若只剩一个分支说明派生退化）。
        assert!(generators.len() >= 3, "{generators:?}");
        assert!(mix_modes.len() >= 2, "{mix_modes:?}");
    }

    #[test]
    fn v6_default_wrong_psk_rejected() {
        let params = SnellV6Params::from_config(&v6_cfg(
            "default", "placeholder-psk-16", "",
        )).unwrap();
        let wrong = SnellV6Params::from_config(&v6_cfg(
            "default", "placeholder-psk-99", "",
        )).unwrap();
        let mut client = V6OuterLayer::new(params).unwrap();
        let mut server = V6OuterLayer::new(wrong).unwrap();
        let wire = client.encode_first(b"request-header").unwrap();
        assert!(server.feed(&wire).is_err());
    }

    #[test]
    fn v6_salt_scatter_roundtrip() {
        // salt 打散/提取互逆，且 wire 上无连续明文 salt。
        let profile = V6Profile::new(b"placeholder-psk-16");
        let salt = [0xabu8; SALT_LEN];
        let mut block = vec![0u8; profile.salt_block_len];
        profile.fill_padding(u32::MAX, &mut block);
        profile.scatter_salt(&salt, &mut block);
        assert_eq!(profile.extract_salt(&block), salt);
        assert!(!block.windows(SALT_LEN).any(|w| w == salt));
    }

    #[test]
    fn v6_unshaped_roundtrip_no_padding() {
        let params = SnellV6Params::from_config(&v6_cfg(
            "unshaped",
            "placeholder-psk-16",
            "",
        ))
        .unwrap();
        let mut client = V6OuterLayer::new(params.clone()).unwrap();
        let mut server = V6OuterLayer::new(params).unwrap();
        let wire = client.encode_first(b"request-header").unwrap();
        // salt(16) + sealed header(23) + sealed payload(14+16)，无 padding
        assert_eq!(wire.len(), 16 + 23 + 30);
        let mut out = Vec::new();
        for byte in &wire {
            out.extend(server.feed(&[*byte]).unwrap());
        }
        assert_eq!(out, vec![b"request-header".to_vec()]);
        // 反方向
        let wire2 = server.encode(b"reply").unwrap();
        assert_eq!(
            client.feed(&wire2).unwrap(),
            vec![b"reply".to_vec()]
        );
        // 零记录：只有 sealed header（23B），无 payload seal；
        // 其后记录 nonce 对齐。
        let zero = client.encode(&[]).unwrap();
        assert_eq!(zero.len(), HEADER_LEN + TAG_LEN);
        assert_eq!(server.feed(&zero).unwrap(), vec![Vec::<u8>::new()]);
        let after = client.encode(b"after").unwrap();
        assert_eq!(server.feed(&after).unwrap(), vec![b"after".to_vec()]);
        let cfg = v6_cfg("unshaped", "placeholder-psk-16", "");
        assert!(ensure_connectable(&cfg).is_ok());
    }

    #[test]
    fn v6_unsafe_raw_plaintext() {
        // unsafe-raw 不是裸明文：7B 明文头 + payload，
        // 零记录为 payloadLen=0 的头，reuse 可用。
        let params = SnellV6Params::from_config(&v6_cfg(
            "unsafe-raw",
            "placeholder-psk-16",
            "",
        ))
        .unwrap();
        let mut outer = V6OuterLayer::new(params.clone()).unwrap();
        assert!(outer.is_raw());
        let wire = outer.encode(b"plain").unwrap();
        assert_eq!(&wire[..HEADER_LEN], &[0x04, 0, 0, 0, 0, 0, 5]);
        assert_eq!(&wire[HEADER_LEN..], b"plain");
        let mut peer = V6OuterLayer::new(params).unwrap();
        let mut out = Vec::new();
        for byte in &wire {
            out.extend(peer.feed(&[*byte]).unwrap());
        }
        assert_eq!(out, vec![b"plain".to_vec()]);
        // 零记录 + 其后记录。
        let zero = outer.encode(&[]).unwrap();
        assert_eq!(zero, vec![0x04, 0, 0, 0, 0, 0, 0]);
        assert_eq!(peer.feed(&zero).unwrap(), vec![Vec::<u8>::new()]);
        let after = outer.encode(b"after").unwrap();
        assert_eq!(peer.feed(&after).unwrap(), vec![b"after".to_vec()]);
        // padLen 非 0 拒绝。
        let mut bad = vec![0x04, 0, 0, 0, 1, 0, 1, b'x', b'y'];
        assert!(peer.feed(&bad).is_err());
        bad[4] = 0;
        let mut cfg = v6_cfg("unsafe-raw", "placeholder-psk-16", "");
        cfg.reuse = true;
        assert!(ensure_connectable(&cfg).is_ok());
    }
    #[test]
    fn pool_key_hashes_all_relevant_config() {
        let base = v6_cfg("default", "placeholder-psk-16", "");
        let key = pool_key(&base);
        assert_eq!(key, pool_key(&base.clone()));
        // key 只存哈希，不含明文 psk。
        assert!(!key.contains("placeholder"), "{key}");
        // 同长度不同 psk 不串话（此前只含 psk.len()）。
        let mut other = base.clone();
        other.psk = "placeholder-psk-99".into();
        assert_eq!(other.psk.len(), base.psk.len());
        assert_ne!(key, pool_key(&other));
        // version / mode 不同不串话。
        let mut other = base.clone();
        other.snell_version = 5;
        assert_ne!(key, pool_key(&other));
        let mut other = base.clone();
        other.mode = "unshaped".into();
        assert_ne!(key, pool_key(&other));
        // obfs 三件套不同不串话。
        for mutate in [
            |c: &mut NodeConfig| c.obfs = "http".into(),
            |c: &mut NodeConfig| c.obfs_host = "example.com".into(),
            |c: &mut NodeConfig| c.obfs_uri = "/x".into(),
        ] {
            let mut other = base.clone();
            mutate(&mut other);
            assert_ne!(key, pool_key(&other));
        }
        // underlying 前置不同不串话。
        let mut other = base.clone();
        other.underlying = Some(Box::new(v6_cfg(
            "default",
            "placeholder-psk-16",
            "",
        )));
        assert_ne!(key, pool_key(&other));
        // shadow-tls 参数不同不串话。
        for mutate in [
            |c: &mut NodeConfig| {
                c.shadow_tls_password = "pw-a".into()
            },
            |c: &mut NodeConfig| {
                c.shadow_tls_sni = "example.com".into()
            },
            |c: &mut NodeConfig| c.shadow_tls_version = 3,
        ] {
            let mut other = base.clone();
            mutate(&mut other);
            assert_ne!(key, pool_key(&other));
        }
    }

    #[test]
    fn reply_stripper_lazy_tunnel_and_error() {
        // tunnel 与首批数据同帧。
        let mut r = ReplyStripper::new(true);
        assert_eq!(
            r.feed(vec![vec![REPLY_TUNNEL, b'h', b'i']]).unwrap(),
            vec![b"hi".to_vec()]
        );
        assert!(!r.pending);
        // tunnel 单独成帧：产出空列表（继续读），下一帧直通。
        let mut r = ReplyStripper::new(true);
        assert!(r.feed(vec![vec![REPLY_TUNNEL]]).unwrap().is_empty());
        assert_eq!(r.feed(vec![b"data".to_vec()]).unwrap(), vec![b"data".to_vec()]);
        // 零帧先于回复：EOF 交付。
        let mut r = ReplyStripper::new(true);
        assert_eq!(r.feed(vec![Vec::new()]).unwrap(), vec![Vec::<u8>::new()]);
        // error = [2, code, len, msg]，跨帧拆分。
        let mut r = ReplyStripper::new(true);
        assert!(r.feed(vec![vec![REPLY_ERROR, 7]]).unwrap().is_empty());
        let err = r.feed(vec![vec![4, b'f', b'a', b'i', b'l']]).unwrap_err();
        assert!(err.contains("code=7") && err.contains("fail"), "{err}");
        // 未知回复码。
        let mut r = ReplyStripper::new(true);
        assert!(r.feed(vec![vec![9]]).is_err());
        // UDP 流（pending=false）直通含首字节 0 的 payload。
        let mut r = ReplyStripper::new(false);
        assert_eq!(r.feed(vec![vec![0, 1]]).unwrap(), vec![vec![0, 1]]);
    }

    #[test]
    fn udp_reply_byte_and_datagram_formats() {
        // 响应格式 [4,ipv4,port,payload]，无 datalen。
        let datagram = udp_response("8.8.8.8", 53, b"answer");
        assert_eq!(datagram[0], 4);
        let (host, port, payload, used) =
            parse_udp_response(&datagram).unwrap().unwrap();
        assert_eq!((host.as_str(), port, payload.as_slice(), used),
                   ("8.8.8.8", 53, b"answer".as_slice(), datagram.len()));
        // IPv6 响应 [6,ipv6,port,payload]（含 v4-mapped）。
        let d6 = udp_response("::ffff:127.0.0.1", 19082, b"x");
        assert_eq!(d6[0], 6);
        let (host, port, payload, _) =
            parse_udp_response(&d6).unwrap().unwrap();
        assert_eq!(port, 19082);
        assert_eq!(payload, b"x".to_vec());
        assert!(host.contains("127.0.0.1"), "{host}");
        // 请求格式：IP 字面量走 [1,0,4/6,ip,port,payload]，
        // 域名走 [1,hostlen,host,port,payload]，均无 datalen。
        let req = udp_request("8.8.8.8", 53, b"q").unwrap();
        assert_eq!(&req[..9], &[1, 0, 4, 8, 8, 8, 8, 0, 53]);
        assert_eq!(&req[9..], b"q");
        let req = udp_request("dns.example.com", 53, b"q").unwrap();
        assert_eq!(req[1], 15);
        assert_eq!(&req[2..17], b"dns.example.com");
        // tunnel 回复单独记录，随后数据报记录。
        let mut stripper = UdpReplyStripper::new();
        assert!(stripper.feed(&[REPLY_TUNNEL]).unwrap().is_empty());
        assert_eq!(
            stripper.feed(&datagram).unwrap(),
            vec![b"answer".to_vec()]
        );
        // tunnel 与首数据报同记录。
        let mut stripper = UdpReplyStripper::new();
        let mut frame = vec![REPLY_TUNNEL];
        frame.extend_from_slice(&datagram);
        assert_eq!(
            stripper.feed(&frame).unwrap(),
            vec![b"answer".to_vec()]
        );
        // 无 tunnel 回复：首记录直接是数据报。
        let mut stripper = UdpReplyStripper::new();
        assert_eq!(
            stripper.feed(&datagram).unwrap(),
            vec![b"answer".to_vec()]
        );
        // 后续数据报逐记录交付。
        assert_eq!(
            stripper.feed(&datagram).unwrap(),
            vec![b"answer".to_vec()]
        );
    }

    #[test]
    fn obfs_header_actual_port_and_crlf_rejected() {
        let mut cfg = v6_cfg("default", "placeholder-psk-16", "http");
        cfg.snell_version = 5;
        cfg.obfs_host = "example.com".into();
        // 实际拨号端口（UDP udp_port）进 Host 头，非 cfg.port。
        let head = obfs_http_header(&cfg, 9999, 42).unwrap();
        let head = String::from_utf8(head).unwrap();
        assert!(head.contains("Host: example.com:9999\r\n"), "{head}");
        assert!(!head.contains(":8443"), "{head}");
        // CR/LF 注入拒绝。
        cfg.obfs_host = "example.com\r\nInjected: 1".into();
        assert!(obfs_http_header(&cfg, 9999, 42).is_err());
        cfg.obfs_host = "example.com".into();
        cfg.obfs_uri = "/x HTTP/1.1\r\nInjected: 1".into();
        assert!(obfs_http_header(&cfg, 9999, 42).is_err());
        // 响应头 CRLF 校验。
        assert!(validate_obfs_response_head(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket"
        )
        .is_ok());
        assert!(validate_obfs_response_head(
            b"HTTP/1.1 101 Switching\nUpgrade: websocket"
        )
        .is_err());
        assert!(validate_obfs_response_head(b"GARBAGE\r\nX: y").is_err());
    }

    #[test]
    fn v6_error_wording_and_ensure() {
        for mode in [
            SnellV6Mode::Default,
            SnellV6Mode::Unshaped,
            SnellV6Mode::UnsafeRaw,
        ] {
            let err = SnellV6Error { mode }.to_string();
            assert!(err.contains(mode.as_str()), "{err}");
            assert!(!err.contains("尽力兼容"), "{err}");
        }
        // ensure_connectable 只校验参数：三 mode + reuse
        // 均放行（不构造编码器跑 Argon2）。
        for mode in ["default", "unshaped", "unsafe-raw"] {
            let mut cfg = v6_cfg(mode, "placeholder-psk-16", "");
            cfg.reuse = true;
            assert!(ensure_connectable(&cfg).is_ok(), "{mode}");
        }
    }

    #[test]
    fn userkey_client_id_in_request_header() {
        // 空 userkey：clientID_len=0，与此前线格式一致。
        let empty = request_header(
            CMD_CONNECT,
            b"",
            Some(("example.com", 443)),
        )
        .unwrap();
        assert_eq!(
            empty,
            [vec![0x01, CMD_CONNECT, 0, 11],
             b"example.com".to_vec(),
             443u16.to_be_bytes().to_vec()]
            .concat()
        );
        // 非空：[0x01, cmd, len, userkey, hostlen, host, port]。
        let key = "user-key-placeholder";
        for cmd in [CMD_CONNECT, CMD_CONNECT_V2] {
            let header = request_header(
                cmd,
                key.as_bytes(),
                Some(("example.com", 443)),
            )
            .unwrap();
            assert_eq!(header[0], 0x01);
            assert_eq!(header[1], cmd);
            assert_eq!(header[2] as usize, key.len());
            assert_eq!(&header[3..3 + key.len()], key.as_bytes());
            assert_eq!(header[3 + key.len()], 11);
        }
        // UDP 请求头无 host 段，ClientID 同样携带。
        let udp = request_header(CMD_UDP, key.as_bytes(), None).unwrap();
        assert_eq!(udp.len(), 3 + key.len());
        assert_eq!(udp[1], CMD_UDP);
        // 255B 上限：恰好放行、超限明确报错不截断。
        assert!(request_header(CMD_CONNECT, &[b'k'; 255], None).is_ok());
        let err = request_header(CMD_CONNECT, &[b'k'; 256], None)
            .unwrap_err();
        assert!(err.contains("255"), "{err}");
    }

    #[test]
    fn userkey_config_validate() {
        // JSON userkey 字段解析 + 校验：v4/v5/v6 均可，
        // 超 255B 拒绝（多字节按 UTF-8 字节计）。
        for version in [4, 5, 6] {
            let json = format!(
                r#"{{"protocol":"snell","host":"127.0.0.1",
                    "port":8443,"psk":"placeholder-psk-16",
                    "snell_version":{version},
                    "userkey":"user-key-placeholder"}}"#
            );
            let cfg: NodeConfig =
                serde_json::from_str(&json).unwrap();
            assert_eq!(cfg.userkey, "user-key-placeholder");
            assert!(cfg.validate().is_ok(), "v{version}");
        }
        let mut cfg = v6_cfg("default", "placeholder-psk-16", "");
        cfg.userkey = "k".repeat(256);
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("userkey"), "{err}");
        cfg.userkey = "用".repeat(85); // 255B
        assert!(cfg.validate().is_ok());
        cfg.userkey = "用".repeat(86); // 258B
        assert!(cfg.validate().is_err());
    }

}
