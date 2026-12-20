//! shadow-tls v2/v3 客户端（Surge shadow-tls-password /
//! shadow-tls-sni / shadow-tls-version 参数，传输层包装）。
//!
//! 协议（公开设计 ihciah/shadow-tls，docs/protocol-en.md 与
//! protocol-v3-en.md；本实现按公开线格式自研，未搬参考代码）：
//! - 客户端与 shadow-tls 服务端建 TCP 后，先做一次真实
//!   TLS 1.3 握手：服务端把握手透明转发给借用站点
//!   （shadow-tls-sni），对观察者呈现真实站点的证书与飞行。
//!   本实现复用 reality_tls 的自研 TLS 1.3 基础
//!   （ClientHello 构造/key_share/HRR/密钥调度/record 层），
//!   证书按 WebPKI 公共根 + SNI 校验（skip-cert-verify 时
//!   跳过链校验但仍验 CertificateVerify 签名与 Finished），
//!   不走 REALITY 的 Ed25519 HMAC 证书认证。
//! - v2：握手完成后内层数据以 TLS ApplicationData 帧封装
//!   （17 03 03 len payload）；首帧 payload 前置 8 字节
//!   HMAC-SHA1(password, 服务端握手期间发出的全部字节)
//!   截断作挑战-响应，服务端验过才切换到数据服务端。
//! - v3：ClientHello legacy session_id 32 字节 = 前 28
//!   随机 + 末 4 字节 HMAC-SHA1(password, ClientHello 报文
//!   （末 4 字节置零）) 截断，服务端据此在转发前识别
//!   客户端；服务端把借用站点回程的 ApplicationData 帧
//!   内容 XOR SHA256(password || ServerRandom) 并前置
//!   4 字节链式 HMAC（初值 ServerRandom），客户端验过
//!   才认定对端是 shadow-tls 服务端（防劫持到借用站点：
//!   验不过则按普通浏览器发一个混淆 HTTP 请求后关闭并
//!   报错，绝不发送内层数据）。握手后数据帧格式
//!   （17 03 03 len）（4B HMAC）（data），HMAC 链初值
//!   ServerRandom+"C"（客户端发送）/+"S"（服务端发送），
//!   每帧先 update(data) 取截断、再 update(截断值) 防
//!   切割/重排/重放；校验失败发 TLS alert 并断开。
//!
//! 限制（如实标注）：
//! - 仅 TLS 1.3 握手（v3 strict 语义；v2 亦只做 1.3，
//!   借用站点不支持 1.3 时明确报错，不降级 1.2）；
//! - 仅 TCP：UDP 经 shadow-tls 节点明确报错（见
//!   quic_client::Manager::open_udp），不静默直连；
//! - 服务端在收到客户端首个数据帧前不切换到数据服务端，
//!   故内层协议必须由客户端先发数据（ss/trojan/vmess/
//!   snell/trusttunnel/VLESS 均如此）；服务端先说话的
//!   内层协议会等到超时，这是协议本身的形态；
//! - 未与真实 shadow-tls 服务端互通实测（无服务端环境），
//!   回环假服务端按公开线格式验证 v2/v3 完整握手与回显。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use sha2::Digest;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};

use crate::chain::{BoxStream, ChunkReadHalf, ChunkWriteHalf, StreamAdapter};
use crate::config::NodeConfig;
use crate::reality_tls::{
    build_client_hello_generic, build_hello_message, parse_ee_alpn,
    parse_server_hello, shared_secret, DerReader, HelloParams,
    RecordReader, RecordState, SessionIdMode,
};
#[cfg(test)]
use crate::reality_tls::GROUP_X25519;
use crate::tls_client::IO_TIMEOUT;

// MARK: - SHA-1 / HMAC-SHA1（协议指定；不引入新依赖，
// 按 FIPS 180-1 / RFC 2104 自研，含标准向量测试）

#[derive(Clone)]
struct Sha1 {
    h: [u32; 5],
    len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            h: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take]
                .copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) =
            (self.h[0], self.h[1], self.h[2], self.h[3], self.h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
    }

    fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // 长度字段直接拼入最后一块（update 会改 len，故手工）。
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 20];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// HMAC-SHA1 增量状态（可克隆，finalize 不消费状态：
/// 协议的链式 HMAC 需要「取截断后继续 update」）。
#[derive(Clone)]
struct HmacSha1 {
    inner: Sha1,
    outer_pad: [u8; 64],
}

impl HmacSha1 {
    fn new(password: &[u8]) -> Self {
        let mut key = [0u8; 64];
        if password.len() > 64 {
            let mut hasher = Sha1::new();
            hasher.update(password);
            key[..20].copy_from_slice(&hasher.finalize());
        } else {
            key[..password.len()].copy_from_slice(password);
        }
        let mut inner = Sha1::new();
        let ipad: Vec<u8> = key.iter().map(|b| b ^ 0x36).collect();
        inner.update(&ipad);
        let mut outer_pad = [0u8; 64];
        for (i, b) in key.iter().enumerate() {
            outer_pad[i] = b ^ 0x5c;
        }
        Self { inner, outer_pad }
    }

    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    fn finalize(&self) -> [u8; 20] {
        let inner_digest = self.inner.clone().finalize();
        let mut outer = Sha1::new();
        outer.update(&self.outer_pad);
        outer.update(&inner_digest);
        outer.finalize()
    }

    fn finalize4(&self) -> [u8; 4] {
        let digest = self.finalize();
        [digest[0], digest[1], digest[2], digest[3]]
    }

    fn finalize8(&self) -> [u8; 8] {
        let digest = self.finalize();
        let mut out = [0u8; 8];
        out.copy_from_slice(&digest[..8]);
        out
    }
}

/// v3 session_id 末 4 字节：HMAC-SHA1(password,
/// ClientHello 握手报文) 截断。调用时报文内 session_id
/// 末 4 字节须已置零（reality_tls 构造器保证）。
pub(crate) fn session_id_hmac(password: &str, client_hello: &[u8]) -> [u8; 4] {
    let mut hmac = HmacSha1::new(password.as_bytes());
    hmac.update(client_hello);
    hmac.finalize4()
}

/// v3 握手残留帧 XOR 密钥：SHA256(password || ServerRandom)。
fn xor_key(password: &str, server_random: &[u8; 32]) -> [u8; 32] {
    let mut hasher = sha2::Sha256::new();
    hasher.update(password.as_bytes());
    hasher.update(server_random);
    hasher.finalize().into()
}

fn xor_slice(data: &mut [u8], key: &[u8; 32]) {
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i % key.len()];
    }
}

/// 链式帧 HMAC：每帧 update(data) 后取 4 字节截断；
/// sep=true 时再 update(截断值)（数据帧防切割），
/// sep=false 时不回填（握手残留帧，与参考协议一致）。
#[derive(Clone)]
struct FrameHmac {
    hmac: HmacSha1,
}

impl FrameHmac {
    fn new(password: &str, init: &[&[u8]]) -> Self {
        let mut hmac = HmacSha1::new(password.as_bytes());
        for part in init {
            hmac.update(part);
        }
        Self { hmac }
    }

    fn tag_for(&mut self, data: &[u8], sep: bool) -> [u8; 4] {
        self.hmac.update(data);
        let tag = self.hmac.finalize4();
        if sep {
            self.hmac.update(&tag);
        }
        tag
    }
}

/// v3 数据帧封装：(17 03 03 len)(4B HMAC)(data)。
/// 调用方保证 data.len() + 4 <= 16384。
fn encode_v3_frame(hmac: &mut FrameHmac, data: &[u8]) -> Vec<u8> {
    let tag = hmac.tag_for(data, true);
    let mut frame = Vec::with_capacity(9 + data.len());
    frame.extend_from_slice(&[23, 0x03, 0x03]);
    frame.extend_from_slice(&((data.len() + 4) as u16).to_be_bytes());
    frame.extend_from_slice(&tag);
    frame.extend_from_slice(data);
    frame
}

/// TLS alert 帧（随机填充，形态同参考实现的关闭帧）。
fn alert_frame() -> Vec<u8> {
    let mut frame = vec![21, 0x03, 0x03, 0, 26];
    frame.extend_from_slice(&crate::random_bytes(26));
    frame
}

// MARK: - 参数

#[derive(Clone)]
pub struct ShadowParams {
    pub password: String,
    /// 握手 SNI；None = 不发 SNI（仅 v2）。
    pub sni: Option<String>,
    pub version: u32,
    pub skip_cert_verify: bool,
}

impl ShadowParams {
    pub fn from_config(cfg: &NodeConfig) -> Option<Self> {
        if !cfg.shadow_tls_enabled() {
            return None;
        }
        let sni = cfg.shadow_tls_sni.trim().to_string();
        Some(Self {
            password: cfg.shadow_tls_password.clone(),
            sni: if sni.is_empty() { None } else { Some(sni) },
            version: cfg.shadow_tls_version_effective(),
            skip_cert_verify: cfg.skip_cert_verify,
        })
    }
}

/// 在已建 TCP 流上做 shadow-tls 握手，返回包装后的
/// 字节流（内层协议在此流上运行）。chain::dial_tcp 在
/// 目标为节点服务器且配置启用 shadow-tls 时调用。
pub async fn wrap_stream(
    stream: BoxStream,
    cfg: &NodeConfig,
) -> Result<BoxStream, String> {
    let params = ShadowParams::from_config(cfg)
        .ok_or("shadow-tls 未启用（缺少 shadow-tls-password）")?;
    let (read_half, write_half) = handshake(stream, &params).await?;
    Ok(Box::pin(StreamAdapter::new(read_half, write_half)))
}

// MARK: - 读写半部

/// v2 共享状态：服务端握手字节的挑战 HMAC 与首帧标记。
/// 读半部在首帧发出前收到的真实 TLS record（NewSession
/// Ticket 等）继续喂入挑战哈希，写半部首帧时取截断。
struct SharedV2 {
    challenge: Option<HmacSha1>,
    first_write_done: bool,
}

type SharedWrite = Arc<tokio::sync::Mutex<WriteHalf<BoxStream>>>;

struct ShadowReadHalf {
    tcp_read: ReadHalf<BoxStream>,
    tcp_write: SharedWrite,
    reader: RecordReader,
    version: u32,
    /// v3 握手残留帧探测。校验失败时恢复探测状态
    /// （数据帧不推进残留链），使数据帧之后到达的
    /// 票据残留帧仍可识别丢弃；线缆形态与参考协议一致。
    ignore: Option<FrameHmac>,
    /// v3 服务端数据帧 HMAC（ServerRandom+"S"）。
    data_hmac: Option<FrameHmac>,
    v2_shared: Option<Arc<Mutex<SharedV2>>>,
    /// v2 真实 TLS 残留 record 试解密状态（服务端应用
    /// 流量密钥）；首个内层数据帧后停用探测。
    server_app_state: Option<RecordState>,
    genuine_detector: bool,
    closed: bool,
}

struct ShadowWriteHalf {
    tcp_write: SharedWrite,
    version: u32,
    /// v3 客户端数据帧 HMAC（ServerRandom+"C"）。
    data_hmac: Option<FrameHmac>,
    v2_shared: Option<Arc<Mutex<SharedV2>>>,
    closed: bool,
}

impl ShadowReadHalf {
    async fn send_alert(write: SharedWrite) {
        let mut write = write.lock().await;
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            write.write_all(&alert_frame()),
        )
        .await;
    }

    async fn read_chunk_inner(&mut self) -> Result<Option<Bytes>, String> {
        if self.closed {
            return Ok(None);
        }
        loop {
            let Some((header, payload)) =
                self.reader.read_record(&mut self.tcp_read).await?
            else {
                self.closed = true;
                return Ok(None);
            };
            match header[0] {
                21 => {
                    // alert：对端关闭。
                    self.closed = true;
                    return Ok(None);
                }
                20 => {
                    // CCS 兼容忽略；v2 首帧前计入挑战哈希。
                    self.hash_v2_genuine(&header, &payload);
                    continue;
                }
                23 => {}
                other => {
                    Self::send_alert(self.tcp_write.clone()).await;
                    return Err(format!(
                        "shadow-tls 收到未知 TLS record type：{other}"
                    ));
                }
            }
            if self.version == 3 {
                // 握手残留帧（NewSessionTicket 等被服务端
                // XOR+HMAC 变换的真实 TLS 帧）：验过即丢弃。
                if let Some(ignore) = &mut self.ignore {
                    if header[1] == 0x03
                        && header[2] == 0x03
                        && payload.len() >= 4
                    {
                        let mut trial = ignore.clone();
                        let tag = trial.tag_for(&payload[4..], false);
                        if tag == payload[..4] {
                            *ignore = trial;
                            continue;
                        }
                    }
                }
                let Some(data_hmac) = &mut self.data_hmac else {
                    return Err("shadow-tls v3 数据 HMAC 状态缺失".into());
                };
                if header[1] != 0x03
                    || header[2] != 0x03
                    || payload.len() < 4
                {
                    Self::send_alert(self.tcp_write.clone()).await;
                    return Err(
                        "shadow-tls v3 数据帧格式无效（疑似劫持/密码错误）"
                            .into(),
                    );
                }
                let tag = data_hmac.tag_for(&payload[4..], true);
                if tag != payload[..4] {
                    Self::send_alert(self.tcp_write.clone()).await;
                    return Err(
                        "shadow-tls v3 数据帧 HMAC 校验失败（疑似劫持/篡改/密码错误）"
                            .into(),
                    );
                }
                if payload.len() == 4 {
                    continue;
                }
                return Ok(Some(Bytes::copy_from_slice(&payload[4..])));
            }
            // v2：首帧发出前到达的只能是真实 TLS 残留帧
            // （服务端尚未切换到数据服务端），计入挑战
            // 哈希后丢弃；首帧后先试解密探测残留票据，
            // 试解密失败即内层数据帧。
            let first_write_done = self
                .v2_shared
                .as_ref()
                .map(|shared| shared.lock().unwrap().first_write_done)
                .unwrap_or(true);
            if !first_write_done {
                self.hash_v2_genuine(&header, &payload);
                continue;
            }
            if self.genuine_detector {
                if let Some(state) = &mut self.server_app_state {
                    let mut trial = state.clone();
                    if let Ok((content_type, content)) =
                        trial.decrypt_record(&header, &payload)
                    {
                        // 真实 TLS record（AEAD 验过不可能是
                        // 内层明文帧）：推进序号状态后丢弃；
                        // KeyUpdate 需更新服务端应用密钥。
                        *state = trial;
                        if content_type == 21 {
                            self.closed = true;
                            return Ok(None);
                        }
                        if content_type == 22 {
                            handle_key_update(state, &content);
                        }
                        continue;
                    }
                }
                self.genuine_detector = false;
            }
            if payload.is_empty() {
                continue;
            }
            return Ok(Some(Bytes::from(payload)));
        }
    }

    fn hash_v2_genuine(&self, header: &[u8; 5], payload: &[u8]) {
        if self.version != 2 {
            return;
        }
        if let Some(shared) = &self.v2_shared {
            let mut shared = shared.lock().unwrap();
            if !shared.first_write_done {
                if let Some(challenge) = &mut shared.challenge {
                    challenge.update(header);
                    challenge.update(payload);
                }
            }
        }
    }
}

/// 处理握手后消息中的 KeyUpdate（更新服务端应用密钥）。
fn handle_key_update(state: &mut RecordState, content: &[u8]) {
    let mut pos = 0usize;
    while pos + 4 <= content.len() {
        let msg_type = content[pos];
        let len = ((content[pos + 1] as usize) << 16)
            | ((content[pos + 2] as usize) << 8)
            | content[pos + 3] as usize;
        pos += 4;
        if pos + len > content.len() {
            return;
        }
        if msg_type == 24 {
            state.update_secret();
        }
        pos += len;
    }
}

impl ChunkReadHalf for ShadowReadHalf {
    fn read_chunk(
        &mut self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Option<Bytes>, String>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move { self.read_chunk_inner().await })
    }
}

impl ShadowWriteHalf {
    async fn write_wire(&self, wire: &[u8]) -> Result<(), String> {
        let mut write = self.tcp_write.lock().await;
        tokio::time::timeout(IO_TIMEOUT, write.write_all(wire))
            .await
            .map_err(|_| "shadow-tls 发送超时".to_string())?
            .map_err(|e| format!("shadow-tls 发送失败：{e}"))
    }

    async fn write_all_inner(&mut self, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        if self.closed {
            return Err("shadow-tls 流已关闭".into());
        }
        if self.version == 3 {
            let Some(data_hmac) = &mut self.data_hmac else {
                return Err("shadow-tls v3 数据 HMAC 状态缺失".into());
            };
            let mut wire = Vec::with_capacity(data.len() + 9);
            for chunk in data.chunks(16380) {
                wire.extend_from_slice(&encode_v3_frame(data_hmac, chunk));
            }
            return self.write_wire(&wire).await;
        }
        // v2：首帧前置 8 字节挑战 HMAC 截断。
        let mut prefix: Vec<u8> = Vec::new();
        if let Some(shared) = &self.v2_shared {
            let mut shared = shared.lock().unwrap();
            if !shared.first_write_done {
                shared.first_write_done = true;
                if let Some(challenge) = shared.challenge.take() {
                    prefix.extend_from_slice(&challenge.finalize8());
                }
            }
        }
        let mut wire = Vec::with_capacity(data.len() + 13);
        let mut rest = data;
        if !prefix.is_empty() {
            let take = rest.len().min(16384 - prefix.len());
            let mut payload = prefix;
            payload.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            wire.extend_from_slice(&[23, 0x03, 0x03]);
            wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            wire.extend_from_slice(&payload);
        }
        for chunk in rest.chunks(16384) {
            wire.extend_from_slice(&[23, 0x03, 0x03]);
            wire.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            wire.extend_from_slice(chunk);
        }
        self.write_wire(&wire).await
    }

    async fn close_write_inner(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let mut write = self.tcp_write.lock().await;
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            write.write_all(&alert_frame()),
        )
        .await;
        let _ = write.shutdown().await;
    }
}

impl ChunkWriteHalf for ShadowWriteHalf {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>,
    > {
        Box::pin(async move { self.write_all_inner(data).await })
    }

    fn close_write(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>>
    {
        Box::pin(async move { self.close_write_inner().await })
    }
}

// MARK: - TLS 1.3 握手（复用 reality_tls 基础）

async fn handshake(
    mut tcp: BoxStream,
    params: &ShadowParams,
) -> Result<(ShadowReadHalf, ShadowWriteHalf), String> {
    if !matches!(params.version, 2 | 3) {
        return Err(format!(
            "shadow-tls-version={} 未实现（支持 2/3）",
            params.version
        ));
    }
    if params.version == 3 && params.sni.is_none() {
        return Err("shadow-tls v3 缺少 shadow-tls-sni".into());
    }
    let hello = HelloParams {
        server_name: params.sni.clone(),
        fingerprint: "chrome".into(),
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        session_id: if params.version == 3 {
            SessionIdMode::ShadowV3 {
                password: params.password.clone(),
            }
        } else {
            SessionIdMode::Random
        },
        browser_extras: false,
    };
    let mut built = build_client_hello_generic(&hello, None)?;
    let mut reader = RecordReader::new();
    // v2 挑战哈希：服务端发出的全部字节（record 线缆原样）。
    let mut challenge = HmacSha1::new(params.password.as_bytes());

    // ServerHello / HelloRetryRequest（同 reality_tls）。
    let mut transcript_prefix: Vec<u8> = Vec::new();
    let (sh, server_hello_msg) = loop {
        let mut record = vec![22u8, 0x03, 0x01];
        record.extend_from_slice(&(built.message.len() as u16).to_be_bytes());
        record.extend_from_slice(&built.message);
        tokio::time::timeout(IO_TIMEOUT, tcp.write_all(&record))
            .await
            .map_err(|_| "shadow-tls 发送 ClientHello 超时".to_string())?
            .map_err(|e| format!("shadow-tls 发送 ClientHello 失败：{e}"))?;
        let server_hello_msg = loop {
            let (header, payload) = reader
                .read_record(&mut tcp)
                .await?
                .ok_or("shadow-tls 服务端在 ServerHello 前关闭连接")?;
            challenge.update(&header);
            challenge.update(&payload);
            match header[0] {
                22 => break payload,
                20 => continue,
                21 => {
                    return Err(format!(
                        "shadow-tls 握手被借用站点拒绝（TLS alert {:?}，检查 shadow-tls-sni）",
                        &payload[..payload.len().min(2)]
                    ))
                }
                other => {
                    return Err(format!(
                        "shadow-tls ServerHello 阶段收到未知 record type：{other}"
                    ))
                }
            }
        };
        let sh = parse_server_hello(&server_hello_msg, &built.session_id)
            .map_err(|e| format!("shadow-tls {e}（借用站点须支持 TLS 1.3）"))?;
        if !sh.is_hrr {
            break (sh, server_hello_msg);
        }
        if !transcript_prefix.is_empty() {
            return Err("shadow-tls 服务端连续要求 HelloRetryRequest".into());
        }
        let hash = sh.cipher.hash(&built.message);
        transcript_prefix.push(254);
        transcript_prefix.extend_from_slice(&[0, 0, hash.len() as u8]);
        transcript_prefix.extend_from_slice(&hash);
        transcript_prefix.extend_from_slice(&server_hello_msg);
        // CH2 原样复用 CH1 session_id（RFC 8446 §4.1.4）；
        // v3 的 session HMAC 只在 CH1 上由服务端校验。
        let mut hello2 = hello.clone();
        hello2.session_id = SessionIdMode::Fixed(built.session_id);
        let (message, session_id) = build_hello_message(
            &mut built,
            &hello2,
            &[sh.group],
            sh.cookie.as_deref(),
        )?;
        built.message = message;
        built.session_id = session_id;
        let _ = tcp.write_all(&[20, 0x03, 0x03, 0, 1, 1]).await;
    };
    let cipher = sh.cipher;
    let server_random = sh.server_random;
    let shared = shared_secret(&mut built, sh.group, &sh.key_share)?;

    // v3 残留帧状态（ServerRandom 已知后初始化）。
    let mut ignore = if params.version == 3 {
        Some(FrameHmac::new(
            &params.password,
            &[&server_random],
        ))
    } else {
        None
    };
    let frame_xor_key = xor_key(&params.password, &server_random);
    let mut v3_authenticated = false;

    // 密钥调度（RFC 8446 §7.1，无 PSK，同 reality_tls）。
    let hash_len = cipher.hash_len();
    let zeros = vec![0u8; hash_len];
    let early_secret = cipher.hkdf_extract(&zeros, &zeros);
    let derived =
        cipher.derive_secret(&early_secret, "derived", &cipher.empty_hash());
    let handshake_secret = cipher.hkdf_extract(&derived, &shared);
    let mut transcript = transcript_prefix;
    transcript.extend_from_slice(&built.message);
    transcript.extend_from_slice(&server_hello_msg);
    let transcript_hash = cipher.hash(&transcript);
    let client_hs_secret = cipher.derive_secret(
        &handshake_secret,
        "c hs traffic",
        &transcript_hash,
    );
    let server_hs_secret = cipher.derive_secret(
        &handshake_secret,
        "s hs traffic",
        &transcript_hash,
    );
    let mut server_hs_state =
        RecordState::new(cipher, server_hs_secret.clone());
    let mut client_hs_state = RecordState::new(cipher, client_hs_secret);

    // 服务端握手飞行：EE / Certificate / CertificateVerify /
    // Finished（CertificateStatus 忽略）。
    let mut flight_buf: Vec<u8> = Vec::new();
    let mut negotiated_alpn: Option<Vec<u8>> = None;
    let mut leaf_cert: Option<Vec<u8>> = None;
    let mut cert_verified = false;
    let mut server_finished_ok = false;
    let mut transcript_before_cert_verify: Vec<u8> = Vec::new();
    while !server_finished_ok {
        while flight_buf.len() >= 4 {
            let msg_type = flight_buf[0];
            let len = ((flight_buf[1] as usize) << 16)
                | ((flight_buf[2] as usize) << 8)
                | flight_buf[3] as usize;
            if flight_buf.len() < 4 + len {
                break;
            }
            let message: Vec<u8> = flight_buf.drain(..4 + len).collect();
            let body = &message[4..];
            match msg_type {
                8 => {
                    negotiated_alpn = parse_ee_alpn(body);
                    transcript.extend_from_slice(&message);
                }
                11 => {
                    let certs = parse_certificate_list(body)?;
                    verify_cert_chain(
                        &certs,
                        params.sni.as_deref(),
                        params.skip_cert_verify,
                    )?;
                    leaf_cert = certs.into_iter().next();
                    transcript.extend_from_slice(&message);
                    transcript_before_cert_verify = transcript.clone();
                }
                15 => {
                    let leaf = leaf_cert
                        .as_deref()
                        .ok_or("CertificateVerify 先于 Certificate 到达")?;
                    verify_certificate_verify(
                        leaf,
                        body,
                        &cipher.hash(&transcript_before_cert_verify),
                    )?;
                    cert_verified = true;
                    transcript.extend_from_slice(&message);
                }
                20 => {
                    if !cert_verified {
                        return Err(
                            "shadow-tls 服务端 Finished 先于证书校验完成到达"
                                .into(),
                        );
                    }
                    let expected = cipher.finished_verify_data(
                        &server_hs_secret,
                        &cipher.hash(&transcript),
                    );
                    if body != expected.as_slice() {
                        return Err(
                            "shadow-tls 服务端 Finished verify_data 不符"
                                .into(),
                        );
                    }
                    transcript.extend_from_slice(&message);
                    server_finished_ok = true;
                }
                22 => {
                    // CertificateStatus（OCSP stapling）：忽略。
                    transcript.extend_from_slice(&message);
                }
                13 => {
                    return Err(
                        "shadow-tls 借用站点要求客户端证书（CertificateRequest），未实现"
                            .into(),
                    )
                }
                other => {
                    return Err(format!(
                        "shadow-tls 未知服务端握手消息类型：{other}"
                    ))
                }
            }
            if server_finished_ok {
                break;
            }
        }
        if server_finished_ok {
            break;
        }
        let (header, payload) = reader
            .read_record(&mut tcp)
            .await?
            .ok_or("shadow-tls 服务端在握手完成前关闭连接")?;
        challenge.update(&header);
        challenge.update(&payload);
        match header[0] {
            23 => {
                let (record_header, record_payload) =
                    if params.version == 3 {
                        match transform_residue(
                            &mut ignore,
                            &frame_xor_key,
                            &header,
                            &payload,
                        ) {
                            Some(restored) => {
                                v3_authenticated = true;
                                restored
                            }
                            None => {
                                // 未变换的真实飞行：对端不是
                                // shadow-tls 服务端（劫持或密码
                                // 错误）。继续完成握手后混淆
                                // 关闭，不发送内层数据。
                                (header, payload)
                            }
                        }
                    } else {
                        (header, payload)
                    };
                let (content_type, content) = server_hs_state
                    .decrypt_record(&record_header, &record_payload)
                    .map_err(|e| {
                        format!("shadow-tls 握手飞行解密失败：{e}")
                    })?;
                if content_type != 22 {
                    return Err(format!(
                        "shadow-tls 握手飞行内层类型非 handshake：{content_type}"
                    ));
                }
                flight_buf.extend_from_slice(&content);
            }
            20 => continue,
            21 => {
                return Err(format!(
                    "shadow-tls 握手被借用站点拒绝（TLS alert {:?}）",
                    &payload[..payload.len().min(2)]
                ))
            }
            other => {
                return Err(format!(
                    "shadow-tls 握手阶段未知 record type：{other}"
                ))
            }
        }
    }

    // 应用流量密钥（transcript 到服务端 Finished）。
    let derived2 =
        cipher.derive_secret(&handshake_secret, "derived", &cipher.empty_hash());
    let master_secret = cipher.hkdf_extract(&derived2, &zeros);
    let transcript_hash = cipher.hash(&transcript);
    let client_app_secret =
        cipher.derive_secret(&master_secret, "c ap traffic", &transcript_hash);
    let server_app_secret =
        cipher.derive_secret(&master_secret, "s ap traffic", &transcript_hash);
    let mut client_app_state = RecordState::new(cipher, client_app_secret);
    let server_app_state = RecordState::new(cipher, server_app_secret);

    // 客户端 Finished。
    let client_verify = cipher.finished_verify_data(
        &client_hs_state.secret.clone(),
        &transcript_hash,
    );
    let mut finished_msg = vec![20u8, 0, 0, client_verify.len() as u8];
    finished_msg.extend_from_slice(&client_verify);
    let record = client_hs_state.encrypt_record(22, &finished_msg)?;
    tokio::time::timeout(IO_TIMEOUT, tcp.write_all(&record))
        .await
        .map_err(|_| "shadow-tls 发送客户端 Finished 超时".to_string())?
        .map_err(|e| format!("shadow-tls 发送客户端 Finished 失败：{e}"))?;

    // v3 服务端认证失败：混淆请求后关闭并报错。
    if params.version == 3 && !v3_authenticated {
        muddle(
            &mut tcp,
            &mut reader,
            &mut client_app_state,
            negotiated_alpn.as_deref(),
            params.sni.as_deref().unwrap_or(""),
        )
        .await;
        return Err(
            "shadow-tls v3 服务端认证失败：握手残留帧 HMAC 不符（密码错误、服务端未启用 v3，或连接被劫持到借用站点）"
                .into(),
        );
    }

    // v2：排空已缓冲的真实 TLS 残留 record（票据等），
    // 计入挑战哈希后丢弃，使首帧 HMAC 与服务端一致。
    if params.version == 2 {
        while let Some((header, payload)) = reader.try_read_buffered() {
            challenge.update(&header);
            challenge.update(&payload);
        }
    }
    reader.timeout = None;

    let (tcp_read, tcp_write) = tokio::io::split(tcp);
    let shared_write: SharedWrite =
        Arc::new(tokio::sync::Mutex::new(tcp_write));
    let v2_shared = if params.version == 2 {
        Some(Arc::new(Mutex::new(SharedV2 {
            challenge: Some(challenge),
            first_write_done: false,
        })))
    } else {
        None
    };
    let read_half = ShadowReadHalf {
        tcp_read,
        tcp_write: shared_write.clone(),
        reader,
        version: params.version,
        ignore,
        data_hmac: if params.version == 3 {
            Some(FrameHmac::new(
                &params.password,
                &[&server_random, b"S"],
            ))
        } else {
            None
        },
        v2_shared: v2_shared.clone(),
        server_app_state: if params.version == 2 {
            Some(server_app_state)
        } else {
            None
        },
        genuine_detector: params.version == 2,
        closed: false,
    };
    let write_half = ShadowWriteHalf {
        tcp_write: shared_write,
        version: params.version,
        data_hmac: if params.version == 3 {
            Some(FrameHmac::new(
                &params.password,
                &[&server_random, b"C"],
            ))
        } else {
            None
        },
        v2_shared,
        closed: false,
    };
    Ok((read_half, write_half))
}

/// v3 握手残留帧还原：验链式 HMAC（sep=false），通过后
/// 去前缀并 XOR 还原为原始 TLS record。验不过返回 None
/// 且不推进探测状态（后续帧仍可探测）。
fn transform_residue(
    ignore: &mut Option<FrameHmac>,
    xor_key: &[u8; 32],
    header: &[u8; 5],
    payload: &[u8],
) -> Option<([u8; 5], Vec<u8>)> {
    let state = ignore.as_mut()?;
    if header[1] != 0x03 || header[2] != 0x03 || payload.len() < 4 {
        return None;
    }
    let mut trial = state.clone();
    let tag = trial.tag_for(&payload[4..], false);
    if tag != payload[..4] {
        return None;
    }
    *state = trial;
    let mut restored = payload[4..].to_vec();
    xor_slice(&mut restored, xor_key);
    let mut restored_header = [23u8, 0x03, 0x03, 0, 0];
    restored_header[3..5]
        .copy_from_slice(&(restored.len() as u16).to_be_bytes());
    Some((restored_header, restored))
}

/// v3 认证失败时的混淆：按协商 ALPN 向借用站点发一个
/// 普通 GET 请求、短暂读取后关闭，形态同浏览器访问。
async fn muddle(
    tcp: &mut BoxStream,
    reader: &mut RecordReader,
    client_app_state: &mut RecordState,
    alpn: Option<&[u8]>,
    server_name: &str,
) {
    let request: Vec<u8> = if alpn == Some(b"h2".as_slice()) {
        // HTTP/2 preface + SETTINGS + HEADERS(GET /)。
        let mut out = Vec::new();
        out.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        out.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        let mut block = vec![0x82u8, 0x87, 0x84];
        block.push(0x01);
        block.push(server_name.len() as u8);
        block.extend_from_slice(server_name.as_bytes());
        let len = block.len();
        out.extend_from_slice(&[
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
            1,
            0x05,
            0, 0, 0, 1,
        ]);
        out.extend_from_slice(&block);
        out
    } else {
        format!(
            "GET / HTTP/1.1\r\nHost: {server_name}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        )
        .into_bytes()
    };
    if let Ok(record) = client_app_state.encrypt_record(23, &request) {
        let _ = tokio::time::timeout(IO_TIMEOUT, tcp.write_all(&record)).await;
    }
    let _ = tokio::time::timeout(
        Duration::from_millis(800),
        reader.read_record(tcp),
    )
    .await;
    let _ = tcp.shutdown().await;
}

// MARK: - 证书校验（WebPKI 链 + CertificateVerify 签名）

/// 解析 Certificate 消息的证书列表（叶子在前）。
fn parse_certificate_list(body: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if body.is_empty() {
        return Err("shadow-tls Certificate 消息为空".into());
    }
    let context_len = body[0] as usize;
    let mut pos = 1 + context_len;
    if pos + 3 > body.len() {
        return Err("shadow-tls Certificate 消息被截断".into());
    }
    let list_len = ((body[pos] as usize) << 16)
        | ((body[pos + 1] as usize) << 8)
        | body[pos + 2] as usize;
    pos += 3;
    let list_end = pos + list_len;
    if list_end > body.len() {
        return Err("shadow-tls Certificate 列表长度无效".into());
    }
    let mut certs = Vec::new();
    while pos + 3 <= list_end {
        let cert_len = ((body[pos] as usize) << 16)
            | ((body[pos + 1] as usize) << 8)
            | body[pos + 2] as usize;
        pos += 3;
        if pos + cert_len + 2 > list_end {
            return Err("shadow-tls 证书条目被截断".into());
        }
        certs.push(body[pos..pos + cert_len].to_vec());
        pos += cert_len;
        let ext_len =
            u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2 + ext_len;
        if pos > list_end {
            return Err("shadow-tls 证书扩展长度无效".into());
        }
    }
    if certs.is_empty() {
        return Err("shadow-tls Certificate 列表为空".into());
    }
    Ok(certs)
}

/// 证书链校验：有 SNI 时 WebPKI 链 + 域名；无 SNI（v2）
/// 时仅链到公共根（无名可验，如实弱于有名校验）；
/// skip-cert-verify 时跳过链校验（签名仍在
/// verify_certificate_verify 校验）。
fn verify_cert_chain(
    certs: &[Vec<u8>],
    sni: Option<&str>,
    skip_cert_verify: bool,
) -> Result<(), String> {
    if skip_cert_verify {
        return Ok(());
    }
    use rustls::client::danger::ServerCertVerifier;
    let roots = Arc::new(rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    });
    let leaf = rustls::pki_types::CertificateDer::from(certs[0].as_slice());
    let intermediates: Vec<rustls::pki_types::CertificateDer<'_>> = certs[1..]
        .iter()
        .map(|der| rustls::pki_types::CertificateDer::from(der.as_slice()))
        .collect();
    let now = rustls::pki_types::UnixTime::now();
    match sni {
        Some(name) => {
            let verifier =
                rustls::client::WebPkiServerVerifier::builder_with_provider(
                    roots,
                    Arc::new(rustls::crypto::ring::default_provider()),
                )
                .build()
                .map_err(|e| format!("shadow-tls 证书校验器初始化失败：{e}"))?;
            let server_name =
                rustls::pki_types::ServerName::try_from(name)
                    .map_err(|_| {
                        format!("shadow-tls-sni={name} 不是有效服务器名")
                    })?
                    .to_owned();
            verifier
                .verify_server_cert(
                    &leaf,
                    &intermediates,
                    &server_name,
                    &[],
                    now,
                )
                .map_err(|e| {
                    format!(
                        "shadow-tls 借用站点证书校验失败（{name}）：{e}"
                    )
                })?;
        }
        None => {
            let parsed =
                rustls::server::ParsedCertificate::try_from(&leaf)
                    .map_err(|e| {
                        format!("shadow-tls 叶子证书解析失败：{e}")
                    })?;
            let provider = rustls::crypto::ring::default_provider();
            rustls::client::verify_server_cert_signed_by_trust_anchor(
                &parsed,
                &roots,
                &intermediates,
                now,
                provider
                    .signature_verification_algorithms
                    .all,
            )
            .map_err(|e| {
                format!("shadow-tls 借用站点证书链校验失败：{e}")
            })?;
        }
    }
    Ok(())
}

/// CertificateVerify 签名校验（ring）：RSA-PSS / ECDSA
/// P-256/P-384 / Ed25519。P-521 等 ring 不支持的方案
/// 明确报错，不跳过校验。
fn verify_certificate_verify(
    leaf_der: &[u8],
    body: &[u8],
    transcript_hash: &[u8],
) -> Result<(), String> {
    if body.len() < 4 {
        return Err("shadow-tls CertificateVerify 被截断".into());
    }
    let scheme = u16::from_be_bytes(body[0..2].try_into().unwrap());
    let sig_len = u16::from_be_bytes(body[2..4].try_into().unwrap()) as usize;
    if 4 + sig_len != body.len() {
        return Err("shadow-tls CertificateVerify 签名长度无效".into());
    }
    let signature = &body[4..];
    let (oid, params_oid, key_bytes) = extract_spki(leaf_der)?;
    use ring::signature::{
        UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1,
        ED25519, RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384,
        RSA_PSS_2048_8192_SHA512,
    };
    // OID 内容字节（不含 tag/len）。
    const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    const OID_RSA_PSS: &[u8] =
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
    const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    let algorithm: &'static dyn ring::signature::VerificationAlgorithm =
        match scheme {
            0x0804 | 0x0809
                if oid == OID_RSA || oid == OID_RSA_PSS =>
            {
                &RSA_PSS_2048_8192_SHA256
            }
            0x0805 | 0x080a
                if oid == OID_RSA || oid == OID_RSA_PSS =>
            {
                &RSA_PSS_2048_8192_SHA384
            }
            0x0806 | 0x080b
                if oid == OID_RSA || oid == OID_RSA_PSS =>
            {
                &RSA_PSS_2048_8192_SHA512
            }
            0x0403 if oid == OID_EC && params_oid.as_deref() == Some(OID_P256) => {
                &ECDSA_P256_SHA256_ASN1
            }
            0x0503 if oid == OID_EC && params_oid.as_deref() == Some(OID_P384) => {
                &ECDSA_P384_SHA384_ASN1
            }
            0x0807 if oid == OID_ED25519 => &ED25519,
            other => {
                return Err(format!(
                    "shadow-tls CertificateVerify 签名方案 {other:#06x} 与叶子证书密钥类型不符或未实现"
                ))
            }
        };
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(transcript_hash);
    UnparsedPublicKey::new(algorithm, &key_bytes)
        .verify(&signed, signature)
        .map_err(|_| {
            "shadow-tls CertificateVerify 签名校验失败".to_string()
        })
}

/// 从叶子证书 DER 提取 SPKI（算法 OID、参数 OID、公钥
/// 字节）。RSA 公钥字节为 RSAPublicKey DER（ring 形态），
/// EC 为未压缩点，Ed25519 为原始 32 字节。
fn extract_spki(
    der: &[u8],
) -> Result<(Vec<u8>, Option<Vec<u8>>, Vec<u8>), String> {
    let mut top = DerReader { data: der, pos: 0 };
    let (tag, cert_body, _) = top.read_tlv()?;
    if tag != 0x30 {
        return Err("shadow-tls 证书不是 SEQUENCE".into());
    }
    let mut cert = DerReader {
        data: cert_body,
        pos: 0,
    };
    let (tag, tbs, _) = cert.read_tlv()?;
    if tag != 0x30 {
        return Err("shadow-tls TBSCertificate 不是 SEQUENCE".into());
    }
    let mut reader = DerReader { data: tbs, pos: 0 };
    let (first_tag, _, _) = reader.read_tlv()?;
    if first_tag != 0xa0 {
        reader.pos = 0;
    }
    reader.read_tlv()?; // serialNumber
    reader.read_tlv()?; // signature
    reader.read_tlv()?; // issuer
    reader.read_tlv()?; // validity
    reader.read_tlv()?; // subject
    let (spki_tag, spki, _) = reader.read_tlv()?;
    if spki_tag != 0x30 {
        return Err("shadow-tls SPKI 不是 SEQUENCE".into());
    }
    let mut spki_reader = DerReader {
        data: spki,
        pos: 0,
    };
    let (alg_tag, alg_body, _) = spki_reader.read_tlv()?;
    if alg_tag != 0x30 {
        return Err("shadow-tls SPKI 算法不是 SEQUENCE".into());
    }
    let mut alg_reader = DerReader {
        data: alg_body,
        pos: 0,
    };
    let (oid_tag, oid, _) = alg_reader.read_tlv()?;
    if oid_tag != 0x06 {
        return Err("shadow-tls SPKI 算法 OID 无效".into());
    }
    let params_oid = if alg_reader.pos < alg_body.len() {
        let (param_tag, param_body, _) = alg_reader.read_tlv()?;
        if param_tag == 0x06 {
            Some(param_body.to_vec())
        } else {
            None
        }
    } else {
        None
    };
    let (key_tag, key_content, _) = spki_reader.read_tlv()?;
    if key_tag != 0x03 || key_content.is_empty() || key_content[0] != 0 {
        return Err("shadow-tls SPKI 公钥 BIT STRING 无效".into());
    }
    Ok((
        oid.to_vec(),
        params_oid,
        key_content[1..].to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reality_tls::Cipher;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha1_and_hmac_vectors() {
        // FIPS 180-1 / RFC 2202 向量。
        let mut hasher = Sha1::new();
        hasher.update(b"abc");
        assert_eq!(
            hex(&hasher.finalize()),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        let mut hasher = Sha1::new();
        for _ in 0..100 {
            hasher.update(&[b'a'; 10000]);
        }
        assert_eq!(
            hex(&hasher.finalize()),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
        // 分片 update 与整段一致（跨块边界）。
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let mut whole = Sha1::new();
        whole.update(&data);
        let mut pieces = Sha1::new();
        for chunk in data.chunks(7) {
            pieces.update(chunk);
        }
        assert_eq!(whole.finalize(), pieces.finalize());

        let mut hmac = HmacSha1::new(&[0x0b; 20]);
        hmac.update(b"Hi There");
        assert_eq!(
            hex(&hmac.finalize()),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        let mut hmac = HmacSha1::new(b"Jefe");
        hmac.update(b"what do ya want for nothing?");
        assert_eq!(
            hex(&hmac.finalize()),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        // 超长密码先哈希（RFC 2202 case 6）。
        let mut hmac = HmacSha1::new(&[0xaa; 80]);
        hmac.update(b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(
            hex(&hmac.finalize()),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112"
        );
        // finalize 不消费状态：链式 update 继续有效。
        let mut hmac = HmacSha1::new(b"key");
        hmac.update(b"one");
        let first = hmac.finalize4();
        hmac.update(b"two");
        let mut expect = HmacSha1::new(b"key");
        expect.update(b"onetwo");
        assert_eq!(hmac.finalize(), expect.finalize());
        assert_ne!(first, hmac.finalize4());
    }

    #[test]
    fn v3_frame_hmac_chain() {
        let server_random = [7u8; 32];
        let mut sender =
            FrameHmac::new("pwd", &[&server_random, b"C"]);
        let mut receiver =
            FrameHmac::new("pwd", &[&server_random, b"C"]);
        let frame1 = encode_v3_frame(&mut sender, b"hello");
        let frame2 = encode_v3_frame(&mut sender, b"world");
        assert_eq!(&frame1[..3], &[23, 0x03, 0x03]);
        assert_eq!(
            u16::from_be_bytes([frame1[3], frame1[4]]) as usize,
            4 + 5
        );
        // 顺序校验通过。
        assert_eq!(
            receiver.tag_for(&frame1[9..], true),
            frame1[5..9]
        );
        assert_eq!(
            receiver.tag_for(&frame2[9..], true),
            frame2[5..9]
        );
        // 重排/篡改校验失败。
        let mut reordered =
            FrameHmac::new("pwd", &[&server_random, b"C"]);
        assert_ne!(
            reordered.tag_for(&frame2[9..], true),
            frame2[5..9]
        );
        let mut tampered = frame1.clone();
        tampered[9] ^= 1;
        let mut receiver2 =
            FrameHmac::new("pwd", &[&server_random, b"C"]);
        assert_ne!(
            receiver2.tag_for(&tampered[9..], true),
            tampered[5..9]
        );
        // 方向隔离：S 链不能验 C 帧。
        let mut wrong_dir =
            FrameHmac::new("pwd", &[&server_random, b"S"]);
        assert_ne!(
            wrong_dir.tag_for(&frame1[9..], true),
            frame1[5..9]
        );
        // 残留帧 sep=false：不回填截断值。
        let mut residue_sender =
            FrameHmac::new("pwd", &[&server_random]);
        let mut residue_receiver =
            FrameHmac::new("pwd", &[&server_random]);
        for data in [&b"flight-one"[..], b"flight-two"] {
            let tag = residue_sender.tag_for(data, false);
            assert_eq!(residue_receiver.tag_for(data, false), tag);
        }
    }

    #[test]
    fn session_id_hmac_in_client_hello() {
        let hello = HelloParams {
            server_name: Some("example.com".into()),
            fingerprint: "chrome".into(),
            alpn: vec![b"h2".to_vec()],
            session_id: SessionIdMode::ShadowV3 {
                password: "secret".into(),
            },
            browser_extras: false,
        };
        let built = build_client_hello_generic(&hello, None).unwrap();
        assert_eq!(&built.message[39..71], &built.session_id);
        // 服务端视角：末 4 置零后重算 HMAC 应相等。
        let mut zeroed = built.message.clone();
        zeroed[67..71].copy_from_slice(&[0u8; 4]);
        assert_eq!(
            session_id_hmac("secret", &zeroed),
            built.session_id[28..]
        );
        assert_ne!(
            session_id_hmac("wrong", &zeroed),
            built.session_id[28..]
        );
        // SNI 在报文中、无压缩证书扩展（27）。
        assert!(built
            .message
            .windows(b"example.com".len())
            .any(|w| w == b"example.com"));
    }

    #[test]
    fn config_validation() {
        let ok = NodeConfig::parse(
            r#"{"protocol":"ss","host":"1.2.3.4","port":443,
                "ss_method":"aes-256-gcm","password":"x",
                "shadow_tls_password":"pwd","shadow_tls_sni":"example.com",
                "shadow_tls_version":3}"#,
        )
        .unwrap();
        assert!(ok.shadow_tls_enabled());
        assert_eq!(ok.shadow_tls_version_effective(), 3);
        // 缺省版本 = 2。
        let v2 = NodeConfig::parse(
            r#"{"protocol":"snell","host":"1.2.3.4","port":443,
                "psk":"x","snell_version":5,"shadow_tls_password":"pwd"}"#,
        )
        .unwrap();
        assert_eq!(v2.shadow_tls_version_effective(), 2);
        // v3 缺 sni、版本 1、QUIC 组合、sni 无密码、IP sni 均报错。
        for json in [
            r#"{"protocol":"ss","host":"h","port":443,"ss_method":"aes-256-gcm","password":"x","shadow_tls_password":"p","shadow_tls_version":3}"#,
            r#"{"protocol":"ss","host":"h","port":443,"ss_method":"aes-256-gcm","password":"x","shadow_tls_password":"p","shadow_tls_version":1}"#,
            r#"{"protocol":"hysteria2","host":"h","port":443,"password":"x","shadow_tls_password":"p"}"#,
            r#"{"protocol":"ss","host":"h","port":443,"ss_method":"aes-256-gcm","password":"x","shadow_tls_sni":"example.com"}"#,
            r#"{"protocol":"ss","host":"h","port":443,"ss_method":"aes-256-gcm","password":"x","shadow_tls_password":"p","shadow_tls_sni":"1.2.3.4","shadow_tls_version":3}"#,
            r#"{"protocol":"trusttunnel","host":"h","port":443,"username":"u","password":"x","tt_protocol":"http3","shadow_tls_password":"p"}"#,
        ] {
            assert!(NodeConfig::parse(json).is_err(), "{json}");
        }
    }

    // MARK: 回环假 shadow-tls 服务端
    //
    // 按公开线格式脚本化：校验 CH（v3 session HMAC / SNI），
    // 以 Ed25519 证书完成 TLS 1.3 握手（客户端测试配置
    // skip-cert-verify，链校验跳过、签名/Finished 照验），
    // v3 把飞行帧做 XOR+HMAC 残留变换、数据帧验 C 链后
    // 以 S 链回显（回显前先发一帧残留票据）；v2 哈希全部
    // 服务端字节、验首帧 8 字节 HMAC 后明文回显。

    fn der_len(out: &mut Vec<u8>, len: usize) {
        if len < 128 {
            out.push(len as u8);
        } else if len < 256 {
            out.extend_from_slice(&[0x81, len as u8]);
        } else {
            out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
        }
    }
    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        der_len(&mut out, content.len());
        out.extend_from_slice(content);
        out
    }
    fn build_ed25519_cert(public_key: &[u8; 32]) -> Vec<u8> {
        let alg = der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70]));
        let name = der_tlv(
            0x30,
            &der_tlv(
                0x31,
                &der_tlv(
                    0x30,
                    &[
                        der_tlv(0x06, &[0x55, 0x04, 0x03]),
                        der_tlv(0x0c, b"example.com"),
                    ]
                    .concat(),
                ),
            ),
        );
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"260101000000Z"),
                der_tlv(0x17, b"360101000000Z"),
            ]
            .concat(),
        );
        let mut spki_key = vec![0u8];
        spki_key.extend_from_slice(public_key);
        let spki = der_tlv(
            0x30,
            &[alg.clone(), der_tlv(0x03, &spki_key)].concat(),
        );
        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0xa0, &der_tlv(0x02, &[2])),
                der_tlv(0x02, &[1]),
                alg.clone(),
                name.clone(),
                validity,
                name,
                spki,
            ]
            .concat(),
        );
        let sig_bits = vec![0u8; 65];
        der_tlv(0x30, &[tbs, alg, der_tlv(0x03, &sig_bits)].concat())
    }

    fn handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![
            msg_type,
            (body.len() >> 16) as u8,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ];
        out.extend_from_slice(body);
        out
    }

    /// 解析 ClientHello 取 (session_id, x25519 份额, 是否含 SNI)。
    fn parse_client_hello(ch: &[u8]) -> ([u8; 32], [u8; 32], bool) {
        let body = &ch[4..];
        assert_eq!(body[34], 32, "session_id 长度");
        let session_id: [u8; 32] = body[35..67].try_into().unwrap();
        let mut pos = 67usize;
        let suites_len =
            u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap())
                as usize;
        pos += 2 + suites_len;
        let compression_len = body[pos] as usize;
        pos += 1 + compression_len;
        let ext_total =
            u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap())
                as usize;
        pos += 2;
        let ext_end = pos + ext_total;
        let mut share = None;
        let mut has_sni = false;
        while pos + 4 <= ext_end {
            let id =
                u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap());
            let len = u16::from_be_bytes(
                body[pos + 2..pos + 4].try_into().unwrap(),
            ) as usize;
            pos += 4;
            let data = &body[pos..pos + len];
            if id == 0 {
                has_sni = data
                    .windows(b"example.com".len())
                    .any(|w| w == b"example.com");
            }
            if id == 51 {
                let list_len =
                    u16::from_be_bytes(data[0..2].try_into().unwrap())
                        as usize;
                let mut p = 2usize;
                while p + 4 <= 2 + list_len {
                    let group = u16::from_be_bytes(
                        data[p..p + 2].try_into().unwrap(),
                    );
                    let share_len = u16::from_be_bytes(
                        data[p + 2..p + 4].try_into().unwrap(),
                    ) as usize;
                    if group == GROUP_X25519 {
                        let mut key = [0u8; 32];
                        key.copy_from_slice(&data[p + 4..p + 4 + share_len]);
                        share = Some(key);
                    }
                    p += 4 + share_len;
                }
            }
            pos += len;
        }
        (session_id, share.expect("x25519 share"), has_sni)
    }

    struct FakeServer {
        version: u32,
        password: String,
        /// v3 时不做残留变换（模拟劫持/密码错误）。
        plain_flight: bool,
    }

    async fn fake_shadow_server(
        listener: tokio::net::TcpListener,
        fake: FakeServer,
    ) -> Result<Vec<u8>, String> {
        let (mut tcp, _) =
            listener.accept().await.map_err(|e| e.to_string())?;
        let mut reader = RecordReader::new();
        let (_, ch) = reader
            .read_record(&mut tcp)
            .await?
            .ok_or("no ClientHello")?;
        let (session_id, client_share, has_sni) = parse_client_hello(&ch);
        if fake.version == 3 {
            assert!(has_sni, "v3 应带 SNI");
            let mut zeroed = ch.clone();
            zeroed[67..71].copy_from_slice(&[0u8; 4]);
            assert_eq!(
                session_id_hmac(&fake.password, &zeroed),
                session_id[28..],
                "v3 session_id HMAC"
            );
        }
        // 服务端 X25519 份额与 ServerHello。
        let server_private = crate::random_bytes(32);
        let mut server_private_arr = [0u8; 32];
        server_private_arr.copy_from_slice(&server_private);
        let server_secret =
            x25519_dalek::StaticSecret::from(server_private_arr);
        let server_public = x25519_dalek::PublicKey::from(&server_secret);
        let shared = server_secret
            .diffie_hellman(&x25519_dalek::PublicKey::from(client_share));
        let server_random_vec = crate::random_bytes(32);
        let mut server_random = [0u8; 32];
        server_random.copy_from_slice(&server_random_vec);
        let cipher = Cipher::Aes128Sha256;
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&[0x03, 0x03]);
        sh_body.extend_from_slice(&server_random);
        sh_body.push(32);
        sh_body.extend_from_slice(&session_id);
        sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
        sh_body.push(0);
        let mut sh_exts = Vec::new();
        sh_exts.extend_from_slice(&43u16.to_be_bytes());
        sh_exts.extend_from_slice(&2u16.to_be_bytes());
        sh_exts.extend_from_slice(&[0x03, 0x04]);
        sh_exts.extend_from_slice(&51u16.to_be_bytes());
        sh_exts.extend_from_slice(&36u16.to_be_bytes());
        sh_exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
        sh_exts.extend_from_slice(&32u16.to_be_bytes());
        sh_exts.extend_from_slice(server_public.as_bytes());
        sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&sh_exts);
        let sh_msg = handshake_msg(2, &sh_body);

        // 密钥调度（服务端视角）。
        let hash_len = cipher.hash_len();
        let zeros = vec![0u8; hash_len];
        let early = cipher.hkdf_extract(&zeros, &zeros);
        let derived =
            cipher.derive_secret(&early, "derived", &cipher.empty_hash());
        let handshake_secret =
            cipher.hkdf_extract(&derived, shared.as_bytes());
        let mut transcript = ch.clone();
        transcript.extend_from_slice(&sh_msg);
        let transcript_hash = cipher.hash(&transcript);
        let client_hs_secret = cipher.derive_secret(
            &handshake_secret,
            "c hs traffic",
            &transcript_hash,
        );
        let server_hs_secret = cipher.derive_secret(
            &handshake_secret,
            "s hs traffic",
            &transcript_hash,
        );
        let mut server_hs_state =
            RecordState::new(cipher, server_hs_secret.clone());
        let mut client_hs_state =
            RecordState::new(cipher, client_hs_secret.clone());

        // 飞行：EE(ALPN http/1.1) + Cert + CertVerify + Finished。
        let signing_key =
            ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let cert_der =
            build_ed25519_cert(signing_key.verifying_key().as_bytes());
        let mut ee_body = Vec::new();
        let alpn_ext: Vec<u8> = {
            let mut ext = Vec::new();
            ext.extend_from_slice(&16u16.to_be_bytes());
            let mut value = Vec::new();
            value.extend_from_slice(&12u16.to_be_bytes());
            value.push(8);
            value.extend_from_slice(b"http/1.1");
            ext.extend_from_slice(&(value.len() as u16).to_be_bytes());
            ext.extend_from_slice(&value);
            ext
        };
        ee_body.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
        ee_body.extend_from_slice(&alpn_ext);
        let ee_msg = handshake_msg(8, &ee_body);
        let mut cert_body = vec![0u8];
        let mut cert_entry = Vec::new();
        cert_entry.extend_from_slice(
            &(cert_der.len() as u32).to_be_bytes()[1..],
        );
        cert_entry.extend_from_slice(&cert_der);
        cert_entry.extend_from_slice(&0u16.to_be_bytes());
        cert_body.extend_from_slice(
            &(cert_entry.len() as u32).to_be_bytes()[1..],
        );
        cert_body.extend_from_slice(&cert_entry);
        let cert_msg = handshake_msg(11, &cert_body);
        let mut transcript_before_cv = transcript.clone();
        transcript_before_cv.extend_from_slice(&ee_msg);
        transcript_before_cv.extend_from_slice(&cert_msg);
        let mut signed = vec![0x20u8; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        signed.push(0);
        signed.extend_from_slice(&cipher.hash(&transcript_before_cv));
        use ed25519_dalek::Signer;
        let signature = signing_key.sign(&signed);
        let mut cv_body = Vec::new();
        cv_body.extend_from_slice(&0x0807u16.to_be_bytes());
        cv_body.extend_from_slice(&64u16.to_be_bytes());
        cv_body.extend_from_slice(&signature.to_bytes());
        let cv_msg = handshake_msg(15, &cv_body);
        let mut transcript_full = transcript_before_cv.clone();
        transcript_full.extend_from_slice(&cv_msg);
        let finished_verify = cipher.finished_verify_data(
            &server_hs_secret,
            &cipher.hash(&transcript_full),
        );
        let finished_msg = handshake_msg(20, &finished_verify);
        transcript_full.extend_from_slice(&finished_msg);

        // 发送 SH + CCS + 飞行（v3 残留变换 / v2 原样并哈希）。
        let mut challenge = HmacSha1::new(fake.password.as_bytes());
        let mut send_wire = Vec::new();
        let mut sh_record = vec![22u8, 0x03, 0x03];
        sh_record
            .extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
        sh_record.extend_from_slice(&sh_msg);
        send_wire.extend_from_slice(&sh_record);
        send_wire.extend_from_slice(&[20, 0x03, 0x03, 0, 1, 1]);
        let flight = [ee_msg, cert_msg, cv_msg, finished_msg].concat();
        let flight_record =
            server_hs_state.encrypt_record(22, &flight)?;
        let mut residue_hmac =
            FrameHmac::new(&fake.password, &[&server_random]);
        let frame_xor_key = xor_key(&fake.password, &server_random);
        if fake.version == 3 && !fake.plain_flight {
            let mut transformed = flight_record[5..].to_vec();
            xor_slice(&mut transformed, &frame_xor_key);
            let tag = residue_hmac.tag_for(&transformed, false);
            send_wire.extend_from_slice(&[23, 0x03, 0x03]);
            send_wire.extend_from_slice(
                &((transformed.len() + 4) as u16).to_be_bytes(),
            );
            send_wire.extend_from_slice(&tag);
            send_wire.extend_from_slice(&transformed);
        } else {
            send_wire.extend_from_slice(&flight_record);
        }
        challenge.update(&send_wire);
        tcp.write_all(&send_wire)
            .await
            .map_err(|e| e.to_string())?;

        // 应用密钥与客户端 Finished 校验。
        let derived2 = cipher.derive_secret(
            &handshake_secret,
            "derived",
            &cipher.empty_hash(),
        );
        let master = cipher.hkdf_extract(&derived2, &zeros);
        let transcript_hash = cipher.hash(&transcript_full);
        let client_app_secret = cipher.derive_secret(
            &master,
            "c ap traffic",
            &transcript_hash,
        );
        let server_app_secret = cipher.derive_secret(
            &master,
            "s ap traffic",
            &transcript_hash,
        );
        let mut server_app_state =
            RecordState::new(cipher, server_app_secret);
        let mut client_app_state =
            RecordState::new(cipher, client_app_secret);
        let (header, payload) = reader
            .read_record(&mut tcp)
            .await?
            .ok_or("no client Finished")?;
        assert_eq!(header[0], 23);
        let (content_type, content) =
            client_hs_state.decrypt_record(&header, &payload)?;
        assert_eq!(content_type, 22);
        let expected_client_finished = cipher.finished_verify_data(
            &client_hs_secret,
            &transcript_hash,
        );
        assert_eq!(&content[4..], expected_client_finished.as_slice());

        if fake.plain_flight {
            // 客户端应混淆发 GET（应用数据加密）后关闭。
            let (header, payload) = reader
                .read_record(&mut tcp)
                .await?
                .ok_or("no muddle request")?;
            let (content_type, content) =
                client_app_state.decrypt_record(&header, &payload)?;
            assert_eq!(content_type, 23);
            assert!(
                content.starts_with(b"GET / HTTP/1.1"),
                "muddle 应为普通 HTTP 请求：{:?}",
                String::from_utf8_lossy(&content[..content.len().min(40)])
            );
            return Ok(content);
        }

        if fake.version == 3 {
            // 先发一帧残留票据（NST 加密帧变换），客户端
            // 应丢弃；再读数据帧验 C 链、S 链回显。
            let nst_msg = handshake_msg(4, &[0u8; 16]);
            let nst_record =
                server_app_state.encrypt_record(22, &nst_msg)?;
            let mut transformed = nst_record[5..].to_vec();
            xor_slice(&mut transformed, &frame_xor_key);
            let tag = residue_hmac.tag_for(&transformed, false);
            let mut wire = vec![23u8, 0x03, 0x03];
            wire.extend_from_slice(
                &((transformed.len() + 4) as u16).to_be_bytes(),
            );
            wire.extend_from_slice(&tag);
            wire.extend_from_slice(&transformed);
            tcp.write_all(&wire).await.map_err(|e| e.to_string())?;

            let mut verify_c =
                FrameHmac::new(&fake.password, &[&server_random, b"C"]);
            let mut send_s =
                FrameHmac::new(&fake.password, &[&server_random, b"S"]);
            let mut received = Vec::new();
            loop {
                let Some((header, payload)) =
                    reader.read_record(&mut tcp).await?
                else {
                    break;
                };
                if header[0] == 21 {
                    break;
                }
                assert_eq!(header[0], 23);
                assert!(payload.len() >= 4);
                let tag = verify_c.tag_for(&payload[4..], true);
                assert_eq!(tag, payload[..4], "C 链 HMAC");
                received.extend_from_slice(&payload[4..]);
                let echo =
                    encode_v3_frame(&mut send_s, &payload[4..]);
                tcp.write_all(&echo)
                    .await
                    .map_err(|e| e.to_string())?;
                if received.len() >= 11 {
                    break;
                }
            }
            Ok(received)
        } else {
            // v2：发一张真实票据（计入挑战哈希），再读首帧
            // 验 8 字节 HMAC、明文回显后续数据。
            let nst_msg = handshake_msg(4, &[0u8; 16]);
            let nst_record =
                server_app_state.encrypt_record(22, &nst_msg)?;
            challenge.update(&nst_record);
            tcp.write_all(&nst_record)
                .await
                .map_err(|e| e.to_string())?;
            // 给客户端读半部时间消费票据并喂入挑战哈希。
            tokio::time::sleep(Duration::from_millis(100)).await;

            let mut received = Vec::new();
            let mut first = true;
            loop {
                let Some((header, payload)) =
                    reader.read_record(&mut tcp).await?
                else {
                    break;
                };
                if header[0] == 21 {
                    break;
                }
                assert_eq!(header[0], 23);
                let data = if first {
                    first = false;
                    assert!(payload.len() > 8);
                    assert_eq!(
                        &payload[..8],
                        &challenge.finalize8(),
                        "v2 首帧挑战 HMAC"
                    );
                    payload[8..].to_vec()
                } else {
                    payload
                };
                received.extend_from_slice(&data);
                let mut wire = vec![23u8, 0x03, 0x03];
                wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
                wire.extend_from_slice(&data);
                tcp.write_all(&wire)
                    .await
                    .map_err(|e| e.to_string())?;
                if received.len() >= 11 {
                    break;
                }
            }
            Ok(received)
        }
    }

    async fn run_loopback(fake: FakeServer) -> (u16, tokio::task::JoinHandle<Result<Vec<u8>, String>>) {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(fake_shadow_server(listener, fake));
        (port, handle)
    }

    #[tokio::test]
    async fn loopback_v3_echo() {
        let (port, server) = run_loopback(FakeServer {
            version: 3,
            password: "pwd3".into(),
            plain_flight: false,
        })
        .await;
        // 经 config + chain::dial_tcp 全链路（ss 节点配置，
        // dial 到节点服务器即 shadow 包装流）。
        let cfg = NodeConfig::parse(&format!(
            r#"{{"protocol":"ss","host":"127.0.0.1","port":{port},
                "ss_method":"aes-256-gcm","password":"x",
                "skip_cert_verify":true,
                "shadow_tls_password":"pwd3",
                "shadow_tls_sni":"example.com",
                "shadow_tls_version":3}}"#
        ))
        .unwrap();
        let mut stream =
            crate::chain::dial_tcp(&cfg, "127.0.0.1", port)
                .await
                .unwrap();
        stream.write_all(b"hello ").await.unwrap();
        stream.write_all(b"world").await.unwrap();
        let mut echoed = vec![0u8; 11];
        tokio::time::timeout(
            Duration::from_secs(5),
            stream.read_exact(&mut echoed),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&echoed, b"hello world");
        stream.shutdown().await.unwrap();
        let received = server.await.unwrap().unwrap();
        assert_eq!(received, b"hello world");
    }

    #[tokio::test]
    async fn loopback_v2_echo() {
        let (port, server) = run_loopback(FakeServer {
            version: 2,
            password: "pwd2".into(),
            plain_flight: false,
        })
        .await;
        let cfg = NodeConfig::parse(&format!(
            r#"{{"protocol":"snell","host":"127.0.0.1","port":{port},
                "psk":"x","snell_version":5,"skip_cert_verify":true,
                "shadow_tls_password":"pwd2"}}"#
        ))
        .unwrap();
        let mut stream =
            crate::chain::dial_tcp(&cfg, "127.0.0.1", port)
                .await
                .unwrap();
        // 先轮询读方向消费票据残留帧（挑战哈希含票据），
        // 再发首帧；真实内层协议写后立即读，票据在首帧
        // 到达服务端前被哈希的时序与此等价。
        let mut probe = [0u8; 1];
        let _ = tokio::time::timeout(
            Duration::from_millis(300),
            stream.read(&mut probe),
        )
        .await;
        stream.write_all(b"hello world").await.unwrap();
        let mut echoed = vec![0u8; 11];
        tokio::time::timeout(
            Duration::from_secs(5),
            stream.read_exact(&mut echoed),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&echoed, b"hello world");
        stream.shutdown().await.unwrap();
        let received = server.await.unwrap().unwrap();
        assert_eq!(received, b"hello world");
    }

    #[tokio::test]
    async fn loopback_v3_unauthenticated_muddles_and_fails() {
        let (port, server) = run_loopback(FakeServer {
            version: 3,
            password: "pwd3".into(),
            plain_flight: true,
        })
        .await;
        let cfg = NodeConfig::parse(&format!(
            r#"{{"protocol":"ss","host":"127.0.0.1","port":{port},
                "ss_method":"aes-256-gcm","password":"x",
                "skip_cert_verify":true,
                "shadow_tls_password":"pwd3",
                "shadow_tls_sni":"example.com",
                "shadow_tls_version":3}}"#
        ))
        .unwrap();
        let result =
            crate::chain::dial_tcp(&cfg, "127.0.0.1", port).await;
        let err = match result {
            Ok(_) => panic!("未认证服务端不应建连成功"),
            Err(e) => e,
        };
        assert!(err.contains("认证失败"), "{err}");
        // 服务端观察到混淆 GET，未收到内层数据。
        let muddle = server.await.unwrap().unwrap();
        assert!(muddle.starts_with(b"GET / HTTP/1.1"));
    }
}
