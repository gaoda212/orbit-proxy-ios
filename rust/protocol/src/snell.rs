//! Snell v4/v5 客户端（clean-room 互操作实现）与 v6 现状说明。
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
//!   响应首字节 tunnel=0 / pong=1 / error=2（后跟 1B 长度 +
//!   消息）；UDP-over-TCP 数据报请求 [0x01, hostlen, host,
//!   port_be, datalen_be, data]，响应 [hostlen, host, port_be,
//!   datalen_be, data]（无 cmd 字节）。
//! - 首帧 padding 取 0x100..0x1FF 随机长度（公开分析所述
//!   首包整形范围）；后续帧小随机 padding。动态记录大小是
//!   发送方策略而非线格式要求，本实现以 16KiB 上限分帧。
//!
//! 未与真实 snell-server 互通实测（无服务端/真机环境）；
//! 回环假服务器按上述公开线格式脚本化验证。
//!
//! Snell v6（实验性）：公开资料可确认——内层请求/响应与
//! 密码学不变（Argon2id 同参数、AES-128-GCM、7B 内层头、
//! 地址编码）、无 obfs、mode=default/unshaped/unsafe-raw、
//! PSK 长度受限、无 QUIC Proxy Mode。default 模式 PSK
//! 派生整形（salt 打散置换/掩码、header AAD 长度序列、
//! padding 目标与 swap 模式的精确派生算法）无公开可复现
//! 规范；当前 default 以 v5 整形帧（padding+swap）尽力
//! 兼容，unshaped/unsafe-raw 按公开语义推导实现，三者
//! 均未与真实 v6 服务端实测、均属实验性，不保证互通、
//! 不冒充已确认兼容。待公开规范或可验证向量出现后修正
//! default 外层派生。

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

/// 请求头：[0x01, cmd, clientID_len=0, (hostlen, host, port_be)?]
pub fn request_header(
    cmd: u8,
    host: Option<(&str, u16)>,
) -> Result<Vec<u8>, String> {
    let mut out = vec![0x01, cmd, 0];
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

/// UDP 数据报请求帧明文。
pub fn udp_request(host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>, String> {
    let hb = host.as_bytes();
    if hb.is_empty() || hb.len() > 255 {
        return Err("snell UDP 目标主机名长度无效".into());
    }
    if payload.len() > u16::MAX as usize {
        return Err("snell UDP 数据报过大".into());
    }
    let mut out = Vec::with_capacity(1 + 1 + hb.len() + 2 + 2 + payload.len());
    out.push(CMD_UDP_FORWARD);
    out.push(hb.len() as u8);
    out.extend_from_slice(hb);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// UDP 数据报响应帧明文（假服务器/测试用；客户端只解码）。
pub fn udp_response(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let hb = host.as_bytes();
    let mut out = Vec::with_capacity(1 + hb.len() + 2 + 2 + payload.len());
    out.push(hb.len() as u8);
    out.extend_from_slice(hb);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// 从明文缓冲解析一个 UDP 响应数据报；不完整返回 Ok(None)。
/// 返回 (host, port, payload, 消耗字节数)。
pub fn parse_udp_response(
    buf: &[u8],
) -> Result<Option<(String, u16, Vec<u8>, usize)>, String> {
    if buf.is_empty() {
        return Ok(None);
    }
    let host_len = buf[0] as usize;
    if host_len == 0 {
        return Err("snell UDP 响应 hostlen=0".into());
    }
    let header_len = 1 + host_len + 2 + 2;
    if buf.len() < header_len {
        return Ok(None);
    }
    let host = String::from_utf8_lossy(&buf[1..1 + host_len]).into_owned();
    let port = u16::from_be_bytes([buf[1 + host_len], buf[2 + host_len]]);
    let data_len =
        u16::from_be_bytes([buf[3 + host_len], buf[4 + host_len]]) as usize;
    if buf.len() < header_len + data_len {
        return Ok(None);
    }
    let payload = buf[header_len..header_len + data_len].to_vec();
    Ok(Some((host, port, payload, header_len + data_len)))
}

// MARK: - Snell v6（实验性：参数解析 + 外层尽力兼容）
//
// 已确认（公开手册/分析）：内层请求/响应与密码学与 v5 相同
// （Argon2id 同参数、AES-128-GCM、7B 内层头、地址编码）、
// 无 obfs、mode=default/unshaped/unsafe-raw、PSK 12-255 字节、
// 无 QUIC Proxy Mode。未确认：各 mode 的外层线格式派生细节
// （见 SnellV6Mode::missing_spec）。因此本节只做三件事：
// 1. 参数解析与校验（SnellV6Params::from_config），配置错误
//    给出具体原因，而不是笼统的「未实现」；
// 2. 外层实现（V6OuterLayer）：default 以 v5 整形帧尽力
//    兼容（实验性、未实测），unshaped/unsafe-raw 按公开
//    语义推导；内层复用 FrameEncoder/FrameDecoder 与
//    request_header/udp_*；拿到公开规范后在此修正
//    default 的 PSK 派生整形；
// 3. 文案统一标注实验性/未实测，不冒充已确认兼容。

/// Snell v6 mode（Surge 手册三值；空字符串等同 default）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnellV6Mode {
    /// PSK 派生整形（salt 打散/掩码、header AAD、padding/swap
    /// 派生），抗流量分析的默认模式。
    Default,
    /// 无整形但保留帧结构（公开资料仅确认语义，未确认布局）。
    Unshaped,
    /// 原始模式（公开资料仅确认语义，未确认分帧/半关闭信号）。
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

    /// 该 mode 尚缺的公开可复现规范条目（错误信息与后续补齐
    /// 清单共用，避免「未实现」一句话掩盖具体缺口）。
    pub fn missing_spec(self) -> &'static [&'static str] {
        match self {
            Self::Default => &[
                "salt 打散置换/掩码的 PSK 派生算法",
                "header AAD 长度序列的派生算法",
                "padding 目标长度与 swap 模式的派生算法",
            ],
            // unshaped/unsafe-raw 已按公开语义实现（见
            // V6OuterLayer 实现与 docs/snell-v6.md 证据链），
            // 无缺失条目；未与真实 v6 服务端互通实测。
            Self::Unshaped => &[],
            Self::UnsafeRaw => &[],
        }
    }
}

/// 解析校验后的 Snell v6 参数。psk 只供未来外层派生使用，
/// Debug 输出脱敏，绝不进日志。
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
    /// 从节点配置解析 v6 参数：version 必须为 6、PSK 须为
    /// 12-255 字节（手册下限，config.rs 此前只查上限）、
    /// obfs 必须为空/off/none（整形由 PSK 派生）、mode 三值。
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

/// v6 实验性错误：外层编解码失败时上报。文案统一标注
/// 「实验性、未与真实 v6 服务端实测」，default 另列具体
/// 缺失规范条目，供上层与测试按关键词识别。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnellV6Error {
    pub mode: SnellV6Mode,
}

impl std::fmt::Display for SnellV6Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.mode {
            SnellV6Mode::Default => write!(
                f,
                "snell v6（mode=default）实验性：外层 PSK 派生整形\
                 无公开可复现规范（缺：{}），当前以 v5 整形帧尽力\
                 兼容、未与真实 v6 服务端实测，不保证互通；\
                 如不通请改用 version=5 服务端",
                self.mode.missing_spec().join("；"),
            ),
            mode => write!(
                f,
                "snell v6（mode={}）实验性：按公开语义推导实现、\
                 未与真实 v6 服务端实测，编解码失败（psk/mode\
                 可能不符）",
                mode.as_str(),
            ),
        }
    }
}

impl std::error::Error for SnellV6Error {}

/// v6 外层接口：encode_first 产出连接首包，encode 后续
/// 帧，feed 增量解码产出内层明文 payload 列表，语义与
/// FrameEncoder/FrameDecoder 对齐。default 实现为实验性
/// 尽力兼容（见 V6OuterLayer），不冒充已确认规范。
pub trait SnellV6OuterLayer {
    fn mode(&self) -> SnellV6Mode;
    fn encode_first(&mut self, inner_first_frame: &[u8])
        -> Result<Vec<u8>, SnellV6Error>;
    fn encode(&mut self, inner_frame: &[u8])
        -> Result<Vec<u8>, SnellV6Error>;
    fn feed(&mut self, wire: &[u8])
        -> Result<Vec<Vec<u8>>, SnellV6Error>;
}

/// v6 外层实现（实验性，未与真实 v6 服务端实测；
/// unshaped/unsafe-raw 按公开语义推导，证据链见
/// docs/snell-v6.md；default 为 v5 整形帧尽力兼容）：
/// - unshaped：「AES-128-GCM only, no PSK-derived shaping，
///   wire looks like plain AEAD (≈ v3)」「skip profile
///   derivation」+ 内层与 v5 相同 => salt 明文 + 7B 帧头
///   AEAD 帧、padLen=0、无 swap；
/// - unsafe-raw：「cleartext, no encryption, PSK not used
///   cryptographically」+ 内层请求/响应不变 => 请求头/
///   回复码/数据明文裸流，半关闭靠 TCP FIN（无零帧，
///   故不支持 reuse）。
pub enum V6OuterLayer {
    Unshaped {
        encoder: FrameEncoder,
        decoder: FrameDecoder,
    },
    UnsafeRaw,
    /// default（实验性）：PSK 派生整形无公开规范，
    /// 以 v5 整形帧（padding+swap）尽力兼容、未实测。
    Default {
        encoder: FrameEncoder,
        decoder: FrameDecoder,
    },
}

impl V6OuterLayer {
    pub fn new(params: SnellV6Params) -> Result<Self, String> {
        match params.mode {
            SnellV6Mode::Unshaped => Ok(Self::Unshaped {
                encoder: FrameEncoder::new_unshaped(&params.psk)?,
                decoder: FrameDecoder::with_shaped(&params.psk, false),
            }),
            SnellV6Mode::UnsafeRaw => {
                if params.reuse {
                    return Err(
                        "snell v6 mode=unsafe-raw 不支持 reuse（明文裸流无零帧半关闭信号）"
                            .into(),
                    );
                }
                Ok(Self::UnsafeRaw)
            }
            SnellV6Mode::Default => Ok(Self::Default {
                encoder: FrameEncoder::new(&params.psk)?,
                decoder: FrameDecoder::with_shaped(&params.psk, true),
            }),
        }
    }

    pub fn is_raw(&self) -> bool {
        matches!(self, Self::UnsafeRaw)
    }
}

impl SnellV6OuterLayer for V6OuterLayer {
    fn mode(&self) -> SnellV6Mode {
        match self {
            Self::Unshaped { .. } => SnellV6Mode::Unshaped,
            Self::UnsafeRaw => SnellV6Mode::UnsafeRaw,
            Self::Default { .. } => SnellV6Mode::Default,
        }
    }
    fn encode_first(&mut self, frame: &[u8]) -> Result<Vec<u8>, SnellV6Error> {
        self.encode(frame)
    }
    fn encode(&mut self, frame: &[u8]) -> Result<Vec<u8>, SnellV6Error> {
        match self {
            Self::Unshaped { encoder, .. } => Ok(encoder.encode(frame)),
            Self::UnsafeRaw => Ok(frame.to_vec()),
            Self::Default { encoder, .. } => Ok(encoder.encode(frame)),
        }
    }
    fn feed(&mut self, wire: &[u8]) -> Result<Vec<Vec<u8>>, SnellV6Error> {
        match self {
            Self::Unshaped { decoder, .. } => decoder
                .feed(wire)
                .map_err(|_| SnellV6Error { mode: SnellV6Mode::Unshaped }),
            Self::UnsafeRaw => {
                if wire.is_empty() {
                    Ok(Vec::new())
                } else {
                    Ok(vec![wire.to_vec()])
                }
            }
            Self::Default { decoder, .. } => decoder
                .feed(wire)
                .map_err(|_| SnellV6Error { mode: SnellV6Mode::Default }),
        }
    }
}

/// v6 连接入口校验：三 mode 均可连接（default 以 v5
/// 整形帧尽力兼容，实验性未实测，不再阻塞）。只做参数
/// 校验，不构造编码器——此前构造 V6OuterLayer 后即丢弃，
/// 白跑一轮 Argon2 派生（codec_halves 还要再派生一次）。
fn ensure_connectable(cfg: &NodeConfig) -> Result<(), String> {
    if cfg.snell_version == 6 {
        let params = SnellV6Params::from_config(cfg)?;
        if params.mode == SnellV6Mode::UnsafeRaw && params.reuse {
            return Err(
                "snell v6 mode=unsafe-raw 不支持 reuse（明文裸流无零帧半关闭信号）"
                    .into(),
            );
        }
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

/// 写侧编解码半部：只持有 encoder（v4/v5 整形帧、v6
/// default 实验性整形帧、v6 unshaped 帧、v6 unsafe-raw
/// 明文）。与读半部无共享状态，underlying-proxy 链式
/// 建连时读写可真正并发（见 chain::StreamAdapter）。
enum SnellEncoder {
    Frame(FrameEncoder),
    Raw,
}

impl SnellEncoder {
    fn encode(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Self::Frame(encoder) => Ok(encoder.encode(payload)),
            Self::Raw => Ok(payload.to_vec()),
        }
    }
    fn is_raw(&self) -> bool {
        matches!(self, Self::Raw)
    }
}

/// 读侧编解码半部：只持有 decoder。
enum SnellDecoder {
    Frame(FrameDecoder),
    Raw,
}

impl SnellDecoder {
    fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        match self {
            // unshaped/v5 解码错误保留具体原因：直接走内层。
            Self::Frame(decoder) => decoder.feed(data),
            Self::Raw => {
                if data.is_empty() {
                    Ok(Vec::new())
                } else {
                    Ok(vec![data.to_vec()])
                }
            }
        }
    }

    /// 解码器未消费残留（reuse 回池断言用）；Raw 无缓冲。
    fn residual_len(&self) -> usize {
        match self {
            Self::Frame(decoder) => decoder.residual_len(),
            Self::Raw => 0,
        }
    }
}

/// 按配置构造拆分的 (decoder, encoder) 半部。
fn codec_halves(
    cfg: &NodeConfig,
) -> Result<(SnellDecoder, SnellEncoder), String> {
    if cfg.snell_version == 6 {
        let params = SnellV6Params::from_config(cfg)?;
        return Ok(match params.mode {
            SnellV6Mode::Unshaped => (
                SnellDecoder::Frame(FrameDecoder::with_shaped(
                    &params.psk,
                    false,
                )),
                SnellEncoder::Frame(FrameEncoder::new_unshaped(
                    &params.psk,
                )?),
            ),
            SnellV6Mode::UnsafeRaw => {
                if params.reuse {
                    return Err(
                        "snell v6 mode=unsafe-raw 不支持 reuse（明文裸流无零帧半关闭信号）"
                            .into(),
                    );
                }
                (SnellDecoder::Raw, SnellEncoder::Raw)
            }
            SnellV6Mode::Default => (
                SnellDecoder::Frame(FrameDecoder::with_shaped(
                    &params.psk, true,
                )),
                SnellEncoder::Frame(FrameEncoder::new(&params.psk)?),
            ),
        });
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
}

async fn open_stream(
    cfg: &NodeConfig,
    port: u16,
    first_plaintext: &[u8],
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

impl SnellReadHalf {
    /// 读一块明文 payload 列表；Ok(None)=对端关闭。
    async fn read_payloads(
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
        if payload.is_empty() && self.encoder.is_raw() {
            // raw 无零帧：半关闭靠 FIN。
            return self.shutdown_transport().await;
        }
        let wire = self.encoder.encode(payload)?;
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

/// 经 Snell 节点建连到目标并等待 tunnel 回复
/// （underlying-proxy 前置用）。
pub async fn connect_stream(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<SnellStream, String> {
    let cmd = if cfg.reuse { CMD_CONNECT_V2 } else { CMD_CONNECT };
    let header = request_header(cmd, Some((target_host, target_port)))?;
    let mut stream = open_stream(cfg, cfg.port, &header).await?;
    let mut pending: Vec<u8> = Vec::new();
    loop {
        match stream.read_payloads().await? {
            None => return Err("snell 服务端在回复前关闭连接".into()),
            Some(payloads) => {
                for payload in payloads {
                    pending.extend_from_slice(&payload);
                    if pending.is_empty() {
                        continue;
                    }
                    match pending[0] {
                        REPLY_TUNNEL => {
                            let rest = pending.split_off(1);
                            if !rest.is_empty() {
                                stream.read.pending.push_back(rest);
                            }
                            return Ok(stream);
                        }
                        REPLY_ERROR => {
                            if pending.len() < 2 {
                                continue;
                            }
                            let msg_len = pending[1] as usize;
                            if pending.len() < 2 + msg_len {
                                continue;
                            }
                            let msg = String::from_utf8_lossy(
                                &pending[2..2 + msg_len],
                            )
                            .into_owned();
                            return Err(format!(
                                "snell 服务端拒绝连接：{msg}"
                            ));
                        }
                        other => {
                            return Err(format!("snell 回复码未知：{other}"))
                        }
                    }
                }
            }
        }
    }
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

/// TCP 连接任务：请求头 -> 等 tunnel 回复 -> 双向转发。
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
        let header = request_header(cmd, Some((&target_host, target_port)))?;
        let mut stream = if cfg.reuse {
            match pool_take(&cfg) {
                Some(mut pooled) => {
                    match pooled.write_payload(&header).await {
                        Ok(()) => pooled,
                        Err(_) => open_stream(&cfg, cfg.port, &header).await?,
                    }
                }
                None => open_stream(&cfg, cfg.port, &header).await?,
            }
        } else {
            open_stream(&cfg, cfg.port, &header).await?
        };
        // 等回复：首明文字节 tunnel=0 / error=2+len+msg。
        let mut pending: Vec<u8> = Vec::new();
        let mut reply_done = false;
        let mut initial: Vec<Vec<u8>> = Vec::new();
        while !reply_done {
            match stream.read_payloads().await? {
                None => return Err("snell 服务端在回复前关闭连接".into()),
                Some(payloads) => {
                    for payload in payloads {
                        if reply_done {
                            initial.push(payload);
                            continue;
                        }
                        pending.extend_from_slice(&payload);
                        if pending.is_empty() {
                            continue;
                        }
                        match pending[0] {
                            REPLY_TUNNEL => {
                                let rest = pending.split_off(1);
                                if !rest.is_empty() {
                                    initial.push(rest);
                                }
                                reply_done = true;
                            }
                            REPLY_ERROR => {
                                if pending.len() < 2 {
                                    continue;
                                }
                                let msg_len = pending[1] as usize;
                                if pending.len() < 2 + msg_len {
                                    continue;
                                }
                                let msg = String::from_utf8_lossy(
                                    &pending[2..2 + msg_len],
                                )
                                .into_owned();
                                return Err(format!(
                                    "snell 服务端拒绝连接：{msg}"
                                ));
                            }
                            other => {
                                return Err(format!(
                                    "snell 回复码未知：{other}"
                                ))
                            }
                        }
                    }
                }
            }
        }
        sink(conn_id, Event::Connected);
        for payload in initial {
            if payload.is_empty() {
                sink(conn_id, Event::Closed);
                return Ok(());
            }
            sink(conn_id, Event::Data(bytes::Bytes::from(payload)));
        }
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

/// UDP 首帧回复剥离状态机：服务端可能先发 1B tunnel
/// 回复（REPLY_TUNNEL=0），且与首个数据报同帧到达
/// （payload = [0, hostlen, host, ...]）。此前只剥离
/// payload 恰为 [0] 的情形，同帧时 0 被当 hostlen=0
/// 报错终止会话。hostlen=0 本身非法，故首字节 0 可
/// 无歧义判定为回复字节；首字节非 0 则无回复、直接
/// 按数据报解析。回复字节与数据报跨帧拆分同样处理。
struct UdpReplyStripper {
    reply_pending: bool,
    plain_buf: Vec<u8>,
}

impl UdpReplyStripper {
    fn new() -> Self {
        Self {
            reply_pending: true,
            plain_buf: Vec::new(),
        }
    }

    /// 喂入一个明文 payload，产出完整数据报 payload 列表。
    fn feed(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        if payload.is_empty() {
            return Ok(Vec::new());
        }
        self.plain_buf.extend_from_slice(payload);
        if self.reply_pending {
            // plain_buf 非空（刚 extend 且 payload 非空）。
            if self.plain_buf[0] == REPLY_TUNNEL {
                self.plain_buf.drain(..1);
            }
            self.reply_pending = false;
        }
        let mut out = Vec::new();
        loop {
            match parse_udp_response(&self.plain_buf)? {
                Some((_h, _p, data, used)) => {
                    self.plain_buf.drain(..used);
                    out.push(data);
                }
                None => break,
            }
        }
        Ok(out)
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
        let header = request_header(CMD_UDP, None)?;
        let port = if cfg.udp_port != 0 { cfg.udp_port } else { cfg.port };
        let mut stream = open_stream(&cfg, port, &header).await?;
        sink(conn_id, Event::Connected);
        let mut stripper = UdpReplyStripper::new();
        loop {
            tokio::select! {
                payload = rx.recv() => {
                    match payload {
                        Some(data) => {
                            let packet =
                                udp_request(&target_host, target_port, &data)?;
                            stream.write_payload(&packet).await?;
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
            if mode == SnellV6Mode::Default {
                assert!(!mode.missing_spec().is_empty());
            } else {
                assert!(mode.missing_spec().is_empty());
            }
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
        // default 以 v5 整形帧尽力兼容：可编码、可往返、
        // 连接入口不再阻塞。
        let params = SnellV6Params::from_config(&v6_cfg(
            "default", "placeholder-psk-16", "",
        )).unwrap();
        let mut client = V6OuterLayer::new(params.clone()).unwrap();
        let mut server = V6OuterLayer::new(params).unwrap();
        let wire = client.encode_first(b"request-header").unwrap();
        assert!(!wire.is_empty());
        let mut out = Vec::new();
        for byte in &wire { out.extend(server.feed(&[*byte]).unwrap()); }
        assert_eq!(out, vec![b"request-header".to_vec()]);
        let cfg = v6_cfg("default", "placeholder-psk-16", "");
        assert!(ensure_connectable(&cfg).is_ok());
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
        let cfg = v6_cfg("unshaped", "placeholder-psk-16", "");
        assert!(ensure_connectable(&cfg).is_ok());
    }

    #[test]
    fn v6_unsafe_raw_plaintext() {
        let params = SnellV6Params::from_config(&v6_cfg(
            "unsafe-raw",
            "placeholder-psk-16",
            "",
        ))
        .unwrap();
        let mut outer = V6OuterLayer::new(params).unwrap();
        assert!(outer.is_raw());
        assert_eq!(outer.encode(b"plain").unwrap(), b"plain".to_vec());
        assert_eq!(outer.feed(b"plain").unwrap(), vec![b"plain".to_vec()]);
        let cfg = v6_cfg("unsafe-raw", "placeholder-psk-16", "");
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
    fn udp_reply_byte_same_frame_as_datagram() {
        let datagram = udp_response("8.8.8.8", 53, b"answer");
        // 回复字节与数据报同帧：此前 hostlen=0 报错。
        let mut stripper = UdpReplyStripper::new();
        let mut frame = vec![REPLY_TUNNEL];
        frame.extend_from_slice(&datagram);
        assert_eq!(
            stripper.feed(&frame).unwrap(),
            vec![b"answer".to_vec()]
        );
        // 回复字节单独一帧、数据报随后。
        let mut stripper = UdpReplyStripper::new();
        assert!(stripper.feed(&[REPLY_TUNNEL]).unwrap().is_empty());
        assert_eq!(
            stripper.feed(&datagram).unwrap(),
            vec![b"answer".to_vec()]
        );
        // 回复字节 + 数据报前半同帧，后半下一帧。
        let mut stripper = UdpReplyStripper::new();
        let mut frame = vec![REPLY_TUNNEL];
        frame.extend_from_slice(&datagram[..3]);
        assert!(stripper.feed(&frame).unwrap().is_empty());
        assert_eq!(
            stripper.feed(&datagram[3..]).unwrap(),
            vec![b"answer".to_vec()]
        );
        // 无回复字节：首帧直接是数据报。
        let mut stripper = UdpReplyStripper::new();
        assert_eq!(
            stripper.feed(&datagram).unwrap(),
            vec![b"answer".to_vec()]
        );
        // 后续数据报首字节不再剥离（hostlen 非零正常解析）。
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
    fn v6_default_wording_experimental_and_ensure() {
        let err = SnellV6Error {
            mode: SnellV6Mode::Default,
        }
        .to_string();
        assert!(err.contains("实验性"), "{err}");
        assert!(err.contains("尽力兼容"), "{err}");
        assert!(err.contains("未与真实 v6 服务端实测"), "{err}");
        let err = SnellV6Error {
            mode: SnellV6Mode::Unshaped,
        }
        .to_string();
        assert!(err.contains("实验性"), "{err}");
        assert!(!err.contains("缺：）"), "{err}");
        // ensure_connectable 只校验参数：unsafe-raw+reuse
        // 拒绝，其余 mode 放行（不构造编码器跑 Argon2）。
        let mut cfg = v6_cfg("unsafe-raw", "placeholder-psk-16", "");
        cfg.reuse = true;
        assert!(ensure_connectable(&cfg).is_err());
        cfg.reuse = false;
        assert!(ensure_connectable(&cfg).is_ok());
    }
}
