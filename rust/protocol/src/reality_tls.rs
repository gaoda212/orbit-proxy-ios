//! 自研 TLS 1.3 客户端（REALITY 专用）+ VLESS 对接。
//!
//! 为什么自研：系统 TLS 与 rustls 都不暴露「自选 X25519
//! key_share 私钥 + 指定 legacy session_id + 自定义证书校验」
//! 三件套，REALITY 握手无法拼在既有 TLS 栈上。本模块按
//! RFC 8446 实现客户端子集：
//! - ClientHello：X25519MLKEM768（0x11ec，ML-KEM-768 封装
//!   密钥 + X25519）与 X25519 双 key_share，authKey 由经典
//!   X25519 份额与服务端静态公钥 pbk 的 ECDH 派生（公开
//!   REALITY 规范），session_id 密封见 reality.rs；
//! - fp 指纹：扩展集合/顺序/ALPN 按浏览器量级近似
//!   （chrome/firefox/safari/ios/android/edge/360/qq/random），
//!   非 uTLS 逐字节复刻，如实标注；
//! - ServerHello（不支持 HelloRetryRequest，出现明确报错；
//!   本实现已预发双份额，REALITY 服务端不应 HRR）；
//! - 握手密钥调度（HKDF-Expand-Label/Derive-Secret）、
//!   EncryptedExtensions/Certificate/CertificateVerify/Finished
//!   解密校验：叶子证书须为 Ed25519 且 signature 字段等于
//!   HMAC-SHA512(authKey, 公钥)，CertificateVerify 以该公钥
//!   验 Ed25519 签名，Finished 验 HMAC——三者缺一即失败关闭，
//!   不回退普通 CA 校验；
//! - 认证失败时按 spx 做简化 spider（HTTP/2 或 HTTP/1.1 GET
//!   借用站点路径后关闭），再报错，不发送任何代理数据；
//! - 应用数据 record 层：AES-128-GCM/SHA256、
//!   AES-256-GCM/SHA384、ChaCha20-Poly1305/SHA256 三套件，
//!   KeyUpdate/NewSessionTicket/close_notify 处理。
//!
//! VLESS 对接含 TCP（cmd=1，Vision padding）与 UDP（cmd=2，
//! 长度前缀数据报、无 padding，plain vision 拦截 UDP/443）。
//! 未与真实 Xray REALITY 服务端互通实测（无服务端环境）；
//! 回环假 REALITY 服务端按公开线格式验证完整握手与回显。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use bytes::{Buf, BytesMut};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(test)]
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use ml_kem::{EncodedSizeUser as _, KemCore as _};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::config::{parse_uuid, NodeConfig};
use crate::quic_client::{Event, EventSink, StreamCmd};
use crate::reality::{
    client_auth_key, parse_public_key, parse_short_id, seal_session_id,
    session_plaintext, verify_cert_hmac,
};
use crate::tls_client::IO_TIMEOUT;
use crate::vision::{encode_addon, VisionDecoder, VisionEncoder};

pub(crate) const GROUP_X25519MLKEM768: u16 = 0x11ec;
pub(crate) const GROUP_X25519: u16 = 0x001d;
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02,
    0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cipher {
    Aes128Sha256,
    Aes256Sha384,
    ChaChaSha256,
}

impl Cipher {
    pub(crate) fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128Sha256),
            0x1302 => Some(Self::Aes256Sha384),
            0x1303 => Some(Self::ChaChaSha256),
            _ => None,
        }
    }
    pub(crate) fn hash_len(&self) -> usize {
        match self {
            Self::Aes256Sha384 => 48,
            _ => 32,
        }
    }
    pub(crate) fn key_len(&self) -> usize {
        match self {
            Self::Aes128Sha256 => 16,
            _ => 32,
        }
    }
    pub(crate) fn hash(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256Sha384 => Sha384::digest(data).to_vec(),
            _ => Sha256::digest(data).to_vec(),
        }
    }
    pub(crate) fn empty_hash(&self) -> Vec<u8> {
        self.hash(&[])
    }
    pub(crate) fn hkdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256Sha384 => {
                let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
                prk.to_vec()
            }
            _ => {
                let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
                prk.to_vec()
            }
        }
    }
    pub(crate) fn hkdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        match self {
            Self::Aes256Sha384 => {
                Hkdf::<Sha384>::from_prk(prk)
                    .expect("prk length")
                    .expand(info, &mut out)
                    .expect("expand length");
            }
            _ => {
                Hkdf::<Sha256>::from_prk(prk)
                    .expect("prk length")
                    .expand(info, &mut out)
                    .expect("expand length");
            }
        }
        out
    }
    /// HKDF-Expand-Label(Secret, Label, Context, Length)，RFC 8446 §7.1。
    pub(crate) fn expand_label(
        &self,
        secret: &[u8],
        label: &str,
        context: &[u8],
        len: usize,
    ) -> Vec<u8> {
        let mut info = Vec::new();
        info.extend_from_slice(&(len as u16).to_be_bytes());
        let full_label = format!("tls13 {label}");
        info.push(full_label.len() as u8);
        info.extend_from_slice(full_label.as_bytes());
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        self.hkdf_expand(secret, &info, len)
    }
    pub(crate) fn derive_secret(
        &self,
        secret: &[u8],
        label: &str,
        transcript_hash: &[u8],
    ) -> Vec<u8> {
        self.expand_label(secret, label, transcript_hash, self.hash_len())
    }
    pub(crate) fn finished_verify_data(
        &self,
        base_secret: &[u8],
        transcript_hash: &[u8],
    ) -> Vec<u8> {
        let finished_key =
            self.expand_label(base_secret, "finished", &[], self.hash_len());
        match self {
            Self::Aes256Sha384 => {
                let mut mac =
                    <Hmac<Sha384> as Mac>::new_from_slice(&finished_key)
                        .expect("hmac key");
                mac.update(transcript_hash);
                mac.finalize().into_bytes().to_vec()
            }
            _ => {
                let mut mac =
                    <Hmac<Sha256> as Mac>::new_from_slice(&finished_key)
                        .expect("hmac key");
                mac.update(transcript_hash);
                mac.finalize().into_bytes().to_vec()
            }
        }
    }
}

/// 已展开密钥调度的 AEAD cipher：record/packet 热路径
/// 每条都 new_from_slice 重做 AES 密钥扩展 + GHASH
/// 子密钥预计算（host 实测 aes-256 约 330ns/次，小
/// record 时占加密 CPU 显著份额）。RecordState 与
/// ShadowQUIC packet key 构造时建一次、全程复用。
#[derive(Clone)]
pub(crate) enum CachedAead {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
}

impl CachedAead {
    pub(crate) fn new(cipher: Cipher, key: &[u8]) -> Result<Self, String> {
        Ok(match cipher {
            Cipher::Aes128Sha256 => Self::Aes128(
                Aes128Gcm::new_from_slice(key)
                    .map_err(|e| e.to_string())?,
            ),
            Cipher::Aes256Sha384 => Self::Aes256(
                Aes256Gcm::new_from_slice(key)
                    .map_err(|e| e.to_string())?,
            ),
            Cipher::ChaChaSha256 => Self::ChaCha(
                ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| e.to_string())?,
            ),
        })
    }

    pub(crate) fn seal_in_place(
        &self,
        nonce: &[u8; 12],
        buf: &mut [u8],
        aad: &[u8],
    ) -> Result<[u8; 16], String> {
        let tag = match self {
            Self::Aes128(c) => {
                c.encrypt_in_place_detached(nonce.into(), aad, buf)
            }
            Self::Aes256(c) => {
                c.encrypt_in_place_detached(nonce.into(), aad, buf)
            }
            Self::ChaCha(c) => {
                c.encrypt_in_place_detached(nonce.into(), aad, buf)
            }
        }
        .map_err(|_| "AEAD 加密失败".to_string())?;
        Ok(tag.as_slice().try_into().expect("AEAD tag 16 字节"))
    }

    /// 原地 open：buf 密文（不含 tag）就地变明文，
    /// 免 aead_decrypt 的整块 Vec 分配 + 拷贝回填。
    pub(crate) fn open_in_place(
        &self,
        nonce: &[u8; 12],
        buf: &mut [u8],
        tag: &[u8],
        aad: &[u8],
    ) -> Result<(), String> {
        if tag.len() != 16 {
            return Err("AEAD tag 长度异常".into());
        }
        let result = match self {
            Self::Aes128(c) => c.decrypt_in_place_detached(
                nonce.into(),
                aad,
                buf,
                aes_gcm::aead::Tag::<Aes128Gcm>::from_slice(tag),
            ),
            Self::Aes256(c) => c.decrypt_in_place_detached(
                nonce.into(),
                aad,
                buf,
                aes_gcm::aead::Tag::<Aes256Gcm>::from_slice(tag),
            ),
            Self::ChaCha(c) => c.decrypt_in_place_detached(
                nonce.into(),
                aad,
                buf,
                aes_gcm::aead::Tag::<ChaCha20Poly1305>::from_slice(tag),
            ),
        };
        result.map_err(|_| "AEAD 解密失败（record 认证不通过）".into())
    }
}

/// 一方向的 record 保护状态（secret 派生 key/iv + 序号）。
#[derive(Clone)]
pub(crate) struct RecordState {
    pub(crate) cipher: Cipher,
    pub(crate) secret: Vec<u8>,
    aead: CachedAead,
    iv: [u8; 12],
    seq: u64,
}

impl RecordState {
    pub(crate) fn new(cipher: Cipher, secret: Vec<u8>) -> Self {
        let key = cipher.expand_label(&secret, "key", &[], cipher.key_len());
        let iv_vec = cipher.expand_label(&secret, "iv", &[], 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        Self {
            cipher,
            secret,
            // key 长度由 expand_label 按套件派生，构造必成功。
            aead: CachedAead::new(cipher, &key).expect("record key"),
            iv,
            seq: 0,
        }
    }
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        nonce
    }
    /// 加密一条 TLSInnerPlaintext（content || type），返回完整 record。
    pub(crate) fn encrypt_record(
        &mut self,
        content_type: u8,
        content: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(5 + content.len() + 1 + 16);
        self.encrypt_record_into(content_type, content, &mut out)?;
        Ok(out)
    }

    /// encrypt_record 的追加版：直接在 out 尾部原地加密
    /// （单次分配、明文只拷贝一次；此前 inner/header/
    /// ciphertext 三个 Vec 拼接）。多 record 可拼进同一
    /// out 一次 write_all。
    pub(crate) fn encrypt_record_into(
        &mut self,
        content_type: u8,
        content: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        let record_len = content.len() + 1 + 16;
        let mut header = [23u8, 0x03, 0x03, 0, 0];
        header[3..].copy_from_slice(
            &(record_len as u16).to_be_bytes(),
        );
        out.reserve(5 + record_len);
        out.extend_from_slice(&header);
        let start = out.len();
        out.extend_from_slice(content);
        out.push(content_type);
        let nonce = self.nonce();
        let tag = self.aead.seal_in_place(
            &nonce,
            &mut out[start..],
            &header,
        )?;
        self.seq += 1;
        out.extend_from_slice(&tag);
        Ok(())
    }
    /// 解密一条 application_data record，返回 (content_type, content)。
    pub(crate) fn decrypt_record(
        &mut self,
        header: &[u8; 5],
        ciphertext: &[u8],
    ) -> Result<(u8, Vec<u8>), String> {
        if ciphertext.len() < 16 {
            return Err("AEAD 解密失败（record 认证不通过）".into());
        }
        let nonce = self.nonce();
        let (body, tag) = ciphertext.split_at(ciphertext.len() - 16);
        let mut plain = body.to_vec();
        self.aead.open_in_place(&nonce, &mut plain, tag, header)?;
        self.seq += 1;
        // 去掉尾部零填充，末字节为真实 content type。
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err("TLS record 内层明文为空".into());
        }
        let content_type = plain[end - 1];
        plain.truncate(end - 1);
        Ok((content_type, plain))
    }
    pub(crate) fn update_secret(&mut self) {
        let next = self.cipher.expand_label(
            &self.secret,
            "traffic upd",
            &[],
            self.cipher.hash_len(),
        );
        *self = Self::new(self.cipher, next);
    }
}

/// 带缓冲的 record 读取（容忍任意 TCP 分片/粘包）。
pub(crate) struct RecordReader {
    pub(crate) buf: BytesMut,
    /// 握手阶段读超时；应用数据阶段置 None（长连接空闲
    /// 不应被 15s 读超时杀死，互通实测）。
    pub(crate) timeout: Option<std::time::Duration>,
}

impl RecordReader {
    pub(crate) fn new() -> Self {
        Self {
            buf: BytesMut::new(),
            timeout: Some(IO_TIMEOUT),
        }
    }
    /// 读一条完整 record：(header, payload)。EOF 且无残留返回 None。
    pub(crate) async fn read_record<S>(
        &mut self,
        stream: &mut S,
    ) -> Result<Option<([u8; 5], Vec<u8>)>, String>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        loop {
            if self.buf.len() >= 5 {
                let len =
                    u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
                if len > 18432 {
                    return Err(format!("TLS record 过大：{len}"));
                }
                if self.buf.len() >= 5 + len {
                    let mut header = [0u8; 5];
                    header.copy_from_slice(&self.buf[..5]);
                    let payload = self.buf[5..5 + len].to_vec();
                    // advance 游标 O(1)，此前 Vec::drain
                    // 每 record 把残留字节整体 memmove。
                    self.buf.advance(5 + len);
                    return Ok(Some((header, payload)));
                }
            }
            // 直接读入 buf 空余容量，免栈上 chunk 中转拷贝。
            if self.buf.capacity() - self.buf.len() < 16384 {
                self.buf.reserve(16384);
            }
            let n = match self.timeout {
                Some(limit) => tokio::time::timeout(
                    limit,
                    stream.read_buf(&mut self.buf),
                )
                .await
                .map_err(|_| "读取 TLS record 超时".to_string())?,
                None => stream.read_buf(&mut self.buf).await,
            }
            .map_err(|e| format!("读取 TLS record 失败：{e}"))?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err("TLS record 被截断（对端关闭）".into());
            }
        }
    }

    /// 取出缓冲中已完整的 record（不读网络）；无完整 record
    /// 返回 None。shadow-tls v2 握手后排空已到达的
    /// NewSessionTicket 等残留 record 时用。
    pub(crate) fn try_read_buffered(
        &mut self,
    ) -> Option<([u8; 5], Vec<u8>)> {
        if self.buf.len() < 5 {
            return None;
        }
        let len =
            u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
        if len > 18432 || self.buf.len() < 5 + len {
            return None;
        }
        let mut header = [0u8; 5];
        header.copy_from_slice(&self.buf[..5]);
        let payload = self.buf[5..5 + len].to_vec();
        self.buf.advance(5 + len);
        Some((header, payload))
    }
}

fn ext(id: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn vec16(items: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + items.len());
    out.extend_from_slice(&(items.len() as u16).to_be_bytes());
    out.extend_from_slice(items);
    out
}

/// fp 指纹画像（近似浏览器量级，非 uTLS 逐字节复刻）：
/// cipher suites / groups / sigalgs / supported_versions /
/// 扩展集合与顺序 / GREASE / 扩展乱序按各浏览器公开
/// ClientHello 形态近似；ed25519 sigalg 为 REALITY 证书
/// 必需而额外保留（与真实浏览器偏差，如实标注）。
struct FpProfile {
    cipher_suites: &'static [u16],
    groups: &'static [u16],
    sigalgs: &'static [u16],
    supported_versions: &'static [u16],
    extension_order: &'static [u16],
    grease: bool,
    shuffle_extensions: bool,
    compress_certificate: Option<u16>,
    record_size_limit: bool,
    delegated_credentials: bool,
}

const GROUP_SECP256R1: u16 = 0x0017;
const GROUP_SECP384R1: u16 = 0x0018;
const GROUP_SECP521R1: u16 = 0x0019;

fn fp_profile(fp: &str) -> FpProfile {
    match fp {
        "firefox" => FpProfile {
            cipher_suites: &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8,
                0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c,
                0x009d, 0x002f, 0x0035,
            ],
            groups: &[
                GROUP_X25519MLKEM768, GROUP_X25519, GROUP_SECP256R1,
                GROUP_SECP384R1, GROUP_SECP521R1, 0x0100, 0x0101,
            ],
            sigalgs: &[
                0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401,
                0x0501, 0x0601, 0x0807,
            ],
            supported_versions: &[0x0304, 0x0303],
            extension_order: &[
                0, 23, 65281, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28,
                27,
            ],
            grease: false,
            shuffle_extensions: false,
            compress_certificate: None,
            record_size_limit: true,
            delegated_credentials: true,
        },
        "safari" | "ios" => FpProfile {
            cipher_suites: &[
                0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030,
                0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c,
                0x009d, 0x002f, 0x0035,
            ],
            groups: &[
                GROUP_X25519MLKEM768, GROUP_X25519, GROUP_SECP256R1,
                GROUP_SECP384R1, GROUP_SECP521R1,
            ],
            sigalgs: &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
                0x0601, 0x0807,
            ],
            supported_versions: &[0x0304, 0x0303, 0x0302, 0x0301],
            extension_order: &[0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 43, 45, 28],
            grease: false,
            shuffle_extensions: false,
            compress_certificate: None,
            record_size_limit: true,
            delegated_credentials: false,
        },
        "android" => FpProfile {
            cipher_suites: &[
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xcca9, 0xcca8,
                0xc02c, 0xc030,
            ],
            groups: &[
                GROUP_X25519MLKEM768, GROUP_X25519, GROUP_SECP256R1,
                GROUP_SECP384R1,
            ],
            sigalgs: &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
                0x0601, 0x0807,
            ],
            supported_versions: &[0x0304, 0x0303],
            extension_order: &[0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 43, 45],
            grease: true,
            shuffle_extensions: true,
            compress_certificate: Some(2),
            record_size_limit: false,
            delegated_credentials: false,
        },
        // chrome / edge / 360 / qq / random / randomized / 空
        _ => FpProfile {
            cipher_suites: &[
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xcca9, 0xcca8,
                0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c,
                0x009d, 0x002f, 0x0035,
            ],
            groups: &[
                GROUP_X25519MLKEM768, GROUP_X25519, GROUP_SECP256R1,
                GROUP_SECP384R1,
            ],
            sigalgs: &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
                0x0601, 0x0807,
            ],
            supported_versions: &[0x0304, 0x0303],
            extension_order: &[
                0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27,
                28,
            ],
            grease: true,
            shuffle_extensions: true,
            compress_certificate: Some(2),
            record_size_limit: false,
            delegated_credentials: false,
        },
    }
}

/// GREASE 值（RFC 8701：0x?a?a 形态）。
fn grease_value(seed: u8) -> u16 {
    let byte = (seed & 0xf0) | 0x0a;
    ((byte as u16) << 8) | byte as u16
}

pub struct RealityParams {
    pub server_name: String,
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub fingerprint: String,
    pub spider_x: String,
    pub alpn: Vec<Vec<u8>>,
    /// ML-DSA-65 校验公钥（1952 字节）；Some 时证书首个
    /// 扩展的 ML-DSA 签名必须验通（fail-closed）。
    pub mldsa65_verify: Option<Vec<u8>>,
}

/// legacy session_id 构造模式（REALITY 密封 / shadow-tls
/// v3 HMAC / 普通随机 / HRR 时原样复用 CH1 的 session_id）。
#[derive(Clone)]
pub(crate) enum SessionIdMode {
    Reality { short_id: [u8; 8] },
    /// shadow-tls v3：前 28 字节随机、末 4 字节为
    /// HMAC-SHA1(password, ClientHello) 截断（计算时末
    /// 4 字节置零，见 shadow_tls::session_id_hmac）。
    ShadowV3 { password: String },
    Random,
    Fixed([u8; 32]),
}

/// 通用 TLS 1.3 ClientHello 参数（REALITY 与 shadow-tls
/// 共用同一构造器，session_id/SNI/扩展集按模式区分）。
#[derive(Clone)]
pub(crate) struct HelloParams {
    /// None/空 = 不发 SNI 扩展（shadow-tls v2 无 sni 时）。
    pub(crate) server_name: Option<String>,
    pub(crate) fingerprint: String,
    pub(crate) alpn: Vec<Vec<u8>>,
    pub(crate) session_id: SessionIdMode,
    /// compress_certificate / delegated_credentials 等
    /// 「服务端可能据此改变飞行形态」的扩展：REALITY
    /// 服务端不据此响应可保留；shadow-tls 对端是真实站点，
    /// 必须关掉，否则可能收到无法解码的压缩证书。
    pub(crate) browser_extras: bool,
}

impl RealityParams {
    pub(crate) fn hello_params(&self) -> HelloParams {
        HelloParams {
            server_name: Some(self.server_name.clone()),
            fingerprint: self.fingerprint.clone(),
            alpn: self.alpn.clone(),
            session_id: SessionIdMode::Reality {
                short_id: self.short_id,
            },
            browser_extras: true,
        }
    }
}

pub(crate) struct ClientHelloBuilt {
    /// 完整握手消息（session_id 已密封）。
    pub(crate) message: Vec<u8>,
    pub(crate) random: [u8; 32],
    pub(crate) session_id: [u8; 32],
    pub(crate) auth_key: [u8; 32],
    x25519_private: [u8; 32],
    x25519_public: [u8; 32],
    hybrid_share: Vec<u8>,
    mlkem_dk: <ml_kem::MlKem768 as ml_kem::KemCore>::DecapsulationKey,
    /// HRR 时生成的 secp256r1/384r1 私钥（ring）。
    ec_private: Option<ring::agreement::EphemeralPrivateKey>,
    ec_group: u16,
}

fn build_client_hello(params: &RealityParams) -> Result<ClientHelloBuilt, String> {
    build_client_hello_generic(
        &params.hello_params(),
        Some(&params.public_key),
    )
}

/// 通用 ClientHello 构造：reality_public_key 为 Some 时
/// 派生 REALITY authKey，否则 auth_key 置零（shadow-tls
/// 不用）。key_share 双份额与 HRR 处理与 REALITY 共用。
pub(crate) fn build_client_hello_generic(
    params: &HelloParams,
    reality_public_key: Option<&[u8; 32]>,
) -> Result<ClientHelloBuilt, String> {
    let random_vec = crate::random_bytes(32);
    let mut random = [0u8; 32];
    random.copy_from_slice(&random_vec);
    let x25519_private_vec = crate::random_bytes(32);
    let mut x25519_private = [0u8; 32];
    x25519_private.copy_from_slice(&x25519_private_vec);
    let (x25519_public, auth_key) = match reality_public_key {
        Some(public_key) => {
            client_auth_key(x25519_private, public_key, &random)
        }
        None => {
            let secret = StaticSecret::from(x25519_private);
            (*PublicKey::from(&secret).as_bytes(), [0u8; 32])
        }
    };
    let mut rng = rand_core::OsRng;
    let (mlkem_dk, mlkem_ek) = ml_kem::MlKem768::generate(&mut rng);
    let mut hybrid_share = mlkem_ek.as_bytes().to_vec();
    hybrid_share.extend_from_slice(&x25519_public);
    let mut built = ClientHelloBuilt {
        message: Vec::new(),
        random,
        session_id: [0u8; 32],
        auth_key,
        x25519_private,
        x25519_public,
        hybrid_share,
        mlkem_dk,
        ec_private: None,
        ec_group: 0,
    };
    let (message, session_id) = build_hello_message(
        &mut built,
        params,
        &[GROUP_X25519MLKEM768, GROUP_X25519],
        None,
    )?;
    built.message = message;
    built.session_id = session_id;
    Ok(built)
}

/// 构造 ClientHello 握手消息并密封 session_id。
/// share_groups 为 key_share 携带的组（HRR 时仅被选组）；
/// cookie 为 HRR cookie 扩展原样回带。
pub(crate) fn build_hello_message(
    built: &mut ClientHelloBuilt,
    params: &HelloParams,
    share_groups: &[u16],
    cookie: Option<&[u8]>,
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let fp = params.fingerprint.to_ascii_lowercase();
    let profile = fp_profile(&fp);
    let grease = grease_value(crate::random_bytes(1)[0]);
    let alpn = if params.alpn.is_empty() {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        params.alpn.clone()
    };
    let mut extensions: Vec<(u16, Vec<u8>)> = Vec::new();
    if let Some(server_name) = params
        .server_name
        .as_deref()
        .filter(|name| !name.is_empty())
    {
        let mut name_list = Vec::new();
        name_list.push(0u8);
        name_list.extend_from_slice(&vec16(server_name.as_bytes()));
        extensions.push((0, vec16(&name_list)));
    }
    extensions.push((23, Vec::new()));
    extensions.push((65281, vec![0]));
    {
        let mut groups = Vec::new();
        if profile.grease {
            groups.extend_from_slice(&grease.to_be_bytes());
        }
        for group in profile.groups {
            groups.extend_from_slice(&group.to_be_bytes());
        }
        extensions.push((10, vec16(&groups)));
    }
    extensions.push((11, vec![1, 0]));
    extensions.push((35, Vec::new()));
    {
        let mut list = Vec::new();
        for proto in &alpn {
            list.push(proto.len() as u8);
            list.extend_from_slice(proto);
        }
        extensions.push((16, vec16(&list)));
    }
    extensions.push((5, vec![1, 0, 0, 0, 0]));
    {
        let mut body = Vec::new();
        for s in profile.sigalgs {
            body.extend_from_slice(&s.to_be_bytes());
        }
        extensions.push((13, vec16(&body)));
    }
    extensions.push((18, Vec::new()));
    if profile.delegated_credentials && params.browser_extras {
        // delegated_credentials：支持的签名算法列表。
        let mut body = Vec::new();
        for s in [0x0403u16, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806] {
            body.extend_from_slice(&s.to_be_bytes());
        }
        extensions.push((34, vec16(&body)));
    }
    {
        let mut shares = Vec::new();
        if profile.grease && cookie.is_none() {
            // GREASE key_share（1 字节份额）。
            shares.extend_from_slice(&grease.to_be_bytes());
            shares.extend_from_slice(&vec16(&[0u8]));
        }
        for group in share_groups {
            let share: Vec<u8> = match *group {
                GROUP_X25519MLKEM768 => built.hybrid_share.clone(),
                GROUP_X25519 => built.x25519_public.to_vec(),
                GROUP_SECP256R1 | GROUP_SECP384R1 => {
                    let algorithm = if *group == GROUP_SECP256R1 {
                        &ring::agreement::ECDH_P256
                    } else {
                        &ring::agreement::ECDH_P384
                    };
                    let private = ring::agreement::EphemeralPrivateKey::generate(
                        algorithm,
                        &ring::rand::SystemRandom::new(),
                    )
                    .map_err(|_| "生成 EC 临时密钥失败".to_string())?;
                    let public = private
                        .compute_public_key()
                        .map_err(|_| "计算 EC 公钥失败".to_string())?;
                    let share = public.as_ref().to_vec();
                    built.ec_private = Some(private);
                    built.ec_group = *group;
                    share
                }
                other => {
                    return Err(format!(
                        "不支持的 key_share 组：{other:#06x}"
                    ))
                }
            };
            shares.extend_from_slice(&group.to_be_bytes());
            shares.extend_from_slice(&vec16(&share));
        }
        extensions.push((51, vec16(&shares)));
    }
    extensions.push((45, vec![1, 1]));
    {
        let mut versions = Vec::new();
        if profile.grease {
            versions.extend_from_slice(&grease.to_be_bytes());
        }
        for v in profile.supported_versions {
            versions.extend_from_slice(&v.to_be_bytes());
        }
        let mut body = vec![versions.len() as u8];
        body.extend_from_slice(&versions);
        extensions.push((43, body));
    }
    if let Some(algo) = profile
        .compress_certificate
        .filter(|_| params.browser_extras)
    {
        let mut body = Vec::new();
        body.extend_from_slice(&vec16(&algo.to_be_bytes()));
        // vec16 已含长度；compress_certificate 为 vec16 of u16 列表，
        // 上面构造即 [len][algo]，正确。
        extensions.push((27, body));
    }
    if profile.record_size_limit {
        extensions.push((28, vec![0x40, 0x01]));
    }
    if let Some(cookie) = cookie {
        extensions.push((44, vec16(cookie)));
    }
    if profile.grease && cookie.is_none() {
        // GREASE 扩展（空体）。
        extensions.push((grease, Vec::new()));
    }

    // 扩展排序：画像顺序优先，其余补末尾；chrome 系乱序
    // （Chrome 扩展顺序随机化行为近似，key_share 不固定位）。
    let mut ordered: Vec<(u16, Vec<u8>)> = Vec::new();
    for id in profile.extension_order {
        if let Some(pos) = extensions.iter().position(|(eid, _)| eid == id) {
            ordered.push(extensions.remove(pos));
        }
    }
    ordered.extend(extensions);
    if profile.shuffle_extensions && cookie.is_none() {
        // Fisher-Yates（随机源 CSPRNG）。
        for i in (1..ordered.len()).rev() {
            let j = (crate::random_u32() as usize) % (i + 1);
            ordered.swap(i, j);
        }
    }
    let mut ext_bytes = Vec::new();
    for (id, body) in &ordered {
        ext_bytes.extend_from_slice(&ext(*id, body));
    }

    let random = built.random;
    let build = |session_id: &[u8; 32], ext_bytes: &[u8]| -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&random);
        body.push(32);
        body.extend_from_slice(session_id);
        let mut suites = Vec::new();
        if profile.grease {
            suites.extend_from_slice(&grease.to_be_bytes());
        }
        for s in profile.cipher_suites {
            suites.extend_from_slice(&s.to_be_bytes());
        }
        body.extend_from_slice(&vec16(&suites));
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&vec16(ext_bytes));
        let mut message = vec![1u8];
        let len = body.len();
        message.extend_from_slice(&[
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
        ]);
        message.extend_from_slice(&body);
        message
    };

    // session_id 占位：REALITY 全零（AAD 语义）、shadow
    // v3 前 28 随机 + 末 4 置零（HMAC 输入语义）、随机/
    // 固定模式直接用最终值。padding 须在密封前定型，
    // 否则密封覆盖的报文与上线报文不一致。
    let placeholder: [u8; 32] = match &params.session_id {
        SessionIdMode::Reality { .. } => [0u8; 32],
        SessionIdMode::ShadowV3 { .. } => {
            let mut id = [0u8; 32];
            id[..28].copy_from_slice(&crate::random_bytes(28));
            id
        }
        SessionIdMode::Random => {
            let mut id = [0u8; 32];
            id.copy_from_slice(&crate::random_bytes(32));
            id
        }
        SessionIdMode::Fixed(id) => *id,
    };
    let mut message = build(&placeholder, &ext_bytes);
    if message.len() < 512 {
        let pad_len = 512 - message.len();
        if pad_len >= 4 {
            let mut padded = ext_bytes.clone();
            padded.extend_from_slice(&ext(21, &vec![0u8; pad_len - 4]));
            ext_bytes = padded;
            message = build(&placeholder, &ext_bytes);
        }
    }
    let session_id = match &params.session_id {
        SessionIdMode::Reality { short_id } => {
            let unix_time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            let plaintext = session_plaintext(unix_time, short_id);
            seal_session_id(
                &built.auth_key,
                &built.random,
                &plaintext,
                &message,
            )
            .map_err(|e| e.to_string())?
        }
        SessionIdMode::ShadowV3 { password } => {
            let mut id = placeholder;
            let tag =
                crate::shadow_tls::session_id_hmac(password, &message);
            id[28..].copy_from_slice(&tag);
            id
        }
        SessionIdMode::Random | SessionIdMode::Fixed(_) => placeholder,
    };
    message[39..71].copy_from_slice(&session_id);
    Ok((message, session_id))
}

pub(crate) struct ServerHelloParsed {
    pub(crate) cipher: Cipher,
    pub(crate) group: u16,
    pub(crate) key_share: Vec<u8>,
    pub(crate) server_random: [u8; 32],
    /// HelloRetryRequest：group 为被选组、key_share 为空、
    /// cookie 为可选 cookie 扩展内容。
    pub(crate) is_hrr: bool,
    pub(crate) cookie: Option<Vec<u8>>,
}

pub(crate) fn parse_server_hello(
    message: &[u8],
    expected_session: &[u8; 32],
) -> Result<ServerHelloParsed, String> {
    // message: type(1) + len(3) + body
    if message.len() < 4 || message[0] != 2 {
        return Err("服务端首条握手消息不是 ServerHello".into());
    }
    let body = &message[4..];
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
        if *pos + n > body.len() {
            return Err("ServerHello 被截断".into());
        }
        let slice = &body[*pos..*pos + n];
        *pos += n;
        Ok(slice)
    };
    let _version = take(&mut pos, 2)?;
    let random = take(&mut pos, 32)?;
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(random);
    let is_hrr = random == HRR_RANDOM;
    let session_len = take(&mut pos, 1)?[0] as usize;
    let session = take(&mut pos, session_len)?;
    if session != expected_session {
        return Err("ServerHello session_id 回显不符".into());
    }
    let cipher_id = u16::from_be_bytes(take(&mut pos, 2)?.try_into().unwrap());
    let cipher = Cipher::from_id(cipher_id)
        .ok_or_else(|| format!("服务端选择未知密码套件：{cipher_id:#06x}"))?;
    let _compression = take(&mut pos, 1)?;
    let ext_total =
        u16::from_be_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
    let ext_end = pos + ext_total;
    if ext_end > body.len() {
        return Err("ServerHello 扩展被截断".into());
    }
    let mut group = None;
    let mut key_share = None;
    let mut cookie = None;
    let mut supported_version_ok = false;
    while pos + 4 <= ext_end {
        let id = u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap());
        let len =
            u16::from_be_bytes(body[pos + 2..pos + 4].try_into().unwrap())
                as usize;
        pos += 4;
        if pos + len > ext_end {
            return Err("ServerHello 扩展长度无效".into());
        }
        let data = &body[pos..pos + len];
        match id {
            43 => {
                supported_version_ok = data == [0x03, 0x04];
            }
            51 => {
                if is_hrr {
                    // HRR key_share 扩展仅含被选组（2B）。
                    if data.len() != 2 {
                        return Err(
                            "HelloRetryRequest key_share 应仅含组 ID".into(),
                        );
                    }
                    group = Some(u16::from_be_bytes(
                        data[0..2].try_into().unwrap(),
                    ));
                } else {
                    if data.len() < 4 {
                        return Err("ServerHello key_share 过短".into());
                    }
                    group = Some(u16::from_be_bytes(
                        data[0..2].try_into().unwrap(),
                    ));
                    let share_len =
                        u16::from_be_bytes(data[2..4].try_into().unwrap())
                            as usize;
                    if 4 + share_len != data.len() {
                        return Err("ServerHello key_share 长度无效".into());
                    }
                    key_share = Some(data[4..].to_vec());
                }
            }
            44 => {
                // cookie 扩展：vec16 内容原样回带 CH2。
                if data.len() < 2 {
                    return Err("HelloRetryRequest cookie 过短".into());
                }
                let len =
                    u16::from_be_bytes(data[0..2].try_into().unwrap())
                        as usize;
                if 2 + len != data.len() {
                    return Err("HelloRetryRequest cookie 长度无效".into());
                }
                cookie = Some(data[2..].to_vec());
            }
            _ => {}
        }
        pos += len;
    }
    if !supported_version_ok {
        return Err("服务端未协商 TLS 1.3（supported_versions 缺失/不符）".into());
    }
    Ok(ServerHelloParsed {
        cipher,
        server_random,
        group: group.ok_or("ServerHello 缺少 key_share")?,
        key_share: if is_hrr {
            Vec::new()
        } else {
            key_share.ok_or("ServerHello 缺少 key_share")?
        },
        is_hrr,
        cookie,
    })
}

/// 由服务端 key_share 计算 ECDHE 共享秘密。
pub(crate) fn shared_secret(
    built: &mut ClientHelloBuilt,
    group: u16,
    server_share: &[u8],
) -> Result<Vec<u8>, String> {
    let secret = StaticSecret::from(built.x25519_private);
    match group {
        GROUP_X25519 => {
            if server_share.len() != 32 {
                return Err("服务端 X25519 key_share 长度无效".into());
            }
            let mut pub_bytes = [0u8; 32];
            pub_bytes.copy_from_slice(server_share);
            Ok(secret
                .diffie_hellman(&PublicKey::from(pub_bytes))
                .as_bytes()
                .to_vec())
        }
        GROUP_X25519MLKEM768 => {
            // 服务端份额：ML-KEM 密文(1088) || X25519 公钥(32)；
            // 共享秘密 = ML-KEM ss(32) || X25519 ss(32)。
            if server_share.len() != 1088 + 32 {
                return Err("服务端 X25519MLKEM768 key_share 长度无效".into());
            }
            use ::kem::Decapsulate;
            let ct = ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(
                &server_share[..1088],
            )
            .map_err(|_| "ML-KEM 密文长度无效".to_string())?;
            let mlkem_ss = built
                .mlkem_dk
                .decapsulate(&ct)
                .map_err(|_| "ML-KEM 解封装失败".to_string())?;
            let mut pub_bytes = [0u8; 32];
            pub_bytes.copy_from_slice(&server_share[1088..]);
            let x_ss = secret.diffie_hellman(&PublicKey::from(pub_bytes));
            let mut out = mlkem_ss.to_vec();
            out.extend_from_slice(x_ss.as_bytes());
            Ok(out)
        }
        GROUP_SECP256R1 | GROUP_SECP384R1 => {
            let algorithm = if group == GROUP_SECP256R1 {
                &ring::agreement::ECDH_P256
            } else {
                &ring::agreement::ECDH_P384
            };
            let private = built
                .ec_private
                .take()
                .ok_or("EC 临时私钥缺失（HRR 状态不符）")?;
            if built.ec_group != group {
                return Err("EC key_share 组与 HRR 被选组不符".into());
            }
            let peer = ring::agreement::UnparsedPublicKey::new(
                algorithm,
                server_share,
            );
            ring::agreement::agree_ephemeral(private, &peer, |secret| {
                secret.to_vec()
            })
            .map_err(|_| "ECDH 共享秘密计算失败".to_string())
        }
        other => Err(format!(
            "服务端选择未支持的 key_share 组：{other:#06x}（支持 X25519MLKEM768/X25519/secp256r1/secp384r1）"
        )),
    }
}

// MARK: X.509 极简解析（叶子证书 Ed25519 公钥 + signature 字段）

pub(crate) struct DerReader<'a> {
    pub(crate) data: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> DerReader<'a> {
    pub(crate) fn read_tlv(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), String> {
        // 返回 (tag, content, whole_tlv)
        let start = self.pos;
        if self.pos + 2 > self.data.len() {
            return Err("证书 DER 被截断".into());
        }
        let tag = self.data[self.pos];
        self.pos += 1;
        let first_len = self.data[self.pos];
        self.pos += 1;
        let len = if first_len & 0x80 == 0 {
            first_len as usize
        } else {
            let n = (first_len & 0x7f) as usize;
            if n == 0 || n > 4 || self.pos + n > self.data.len() {
                return Err("证书 DER 长度无效".into());
            }
            let mut value = 0usize;
            for i in 0..n {
                value = (value << 8) | self.data[self.pos + i] as usize;
            }
            self.pos += n;
            value
        };
        if self.pos + len > self.data.len() {
            return Err("证书 DER 内容被截断".into());
        }
        let content = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, content, &self.data[start..self.pos]))
    }
}

/// 从叶子证书 DER 提取 (Ed25519 公钥, signatureValue
/// 字节, 首个扩展值)。非 Ed25519 证书返回 Err
/// （REALITY 认证失败路径）。首个扩展值供 ML-DSA-65
/// 签名校验（公开线格式：签名置于临时证书首个扩展）。
pub fn parse_ed25519_cert(
    der: &[u8],
) -> Result<([u8; 32], Vec<u8>, Option<Vec<u8>>), String> {
    let mut top = DerReader { data: der, pos: 0 };
    let (tag, cert_body, _) = top.read_tlv()?;
    if tag != 0x30 {
        return Err("证书不是 SEQUENCE".into());
    }
    let mut cert = DerReader {
        data: cert_body,
        pos: 0,
    };
    let (tag, tbs, _) = cert.read_tlv()?;
    if tag != 0x30 {
        return Err("证书 TBSCertificate 不是 SEQUENCE".into());
    }
    let (_alg_tag, _alg, _) = cert.read_tlv()?; // signatureAlgorithm
    let (sig_tag, sig_content, _) = cert.read_tlv()?;
    if sig_tag != 0x03 || sig_content.is_empty() || sig_content[0] != 0 {
        return Err("证书 signatureValue 不是 BIT STRING".into());
    }
    let signature = sig_content[1..].to_vec();

    // TBSCertificate: [0] version?, serial, signature, issuer,
    // validity, subject, subjectPublicKeyInfo, ...
    let mut tbs_reader = DerReader { data: tbs, pos: 0 };
    let (first_tag, _, _) = tbs_reader.read_tlv()?;
    if first_tag != 0xa0 {
        // 无 version 字段时 first 已是 serial，退回重读。
        tbs_reader.pos = 0;
    }
    tbs_reader.read_tlv()?; // serialNumber
    tbs_reader.read_tlv()?; // signature
    tbs_reader.read_tlv()?; // issuer
    tbs_reader.read_tlv()?; // validity
    tbs_reader.read_tlv()?; // subject
    let (spki_tag, spki, _) = tbs_reader.read_tlv()?;
    if spki_tag != 0x30 {
        return Err("证书 SPKI 不是 SEQUENCE".into());
    }
    let mut spki_reader = DerReader {
        data: spki,
        pos: 0,
    };
    let (_, alg_body, _) = spki_reader.read_tlv()?;
    // Ed25519 OID 1.3.101.112 = 06 03 2b 65 70
    let mut alg_reader = DerReader {
        data: alg_body,
        pos: 0,
    };
    let (oid_tag, oid, _) = alg_reader.read_tlv()?;
    if oid_tag != 0x06 || oid != [0x2b, 0x65, 0x70] {
        return Err("叶子证书不是 Ed25519（REALITY 认证失败）".into());
    }
    let (key_tag, key_content, _) = spki_reader.read_tlv()?;
    if key_tag != 0x03 || key_content.len() != 33 || key_content[0] != 0 {
        return Err("证书 Ed25519 公钥 BIT STRING 无效".into());
    }
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&key_content[1..]);
    // TBSCertificate 余下可选字段：[1]/[2] unique ID、
    // [3] extensions（EXPLICIT SEQUENCE OF Extension）。
    // 取首个扩展的 extnValue（OCTET STRING 内容）。
    let mut first_extension: Option<Vec<u8>> = None;
    while tbs_reader.pos < tbs.len() {
        let (tag, content, _) = tbs_reader.read_tlv()?;
        if tag != 0xa3 {
            continue;
        }
        let mut ext_reader = DerReader { data: content, pos: 0 };
        let (seq_tag, seq_body, _) = ext_reader.read_tlv()?;
        if seq_tag != 0x30 {
            return Err("证书 extensions 不是 SEQUENCE".into());
        }
        let mut list_reader = DerReader { data: seq_body, pos: 0 };
        if list_reader.pos < seq_body.len() {
            let (ext_tag, ext_body, _) = list_reader.read_tlv()?;
            if ext_tag != 0x30 {
                return Err("证书 extension 不是 SEQUENCE".into());
            }
            let mut field_reader = DerReader { data: ext_body, pos: 0 };
            field_reader.read_tlv()?; // extnID OID
            let (mut value_tag, mut value, _) = field_reader.read_tlv()?;
            if value_tag == 0x01 {
                // critical BOOLEAN 在 extnValue 之前。
                let next = field_reader.read_tlv()?;
                value_tag = next.0;
                value = next.1;
            }
            if value_tag != 0x04 {
                return Err("证书 extnValue 不是 OCTET STRING".into());
            }
            first_extension = Some(value.to_vec());
        }
        break;
    }
    Ok((public_key, signature, first_extension))
}

/// 解析 Certificate 消息取叶子证书 DER。
fn parse_certificate_message(body: &[u8]) -> Result<Vec<u8>, String> {
    if body.is_empty() {
        return Err("Certificate 消息为空".into());
    }
    let context_len = body[0] as usize;
    let mut pos = 1 + context_len;
    if pos + 3 > body.len() {
        return Err("Certificate 消息被截断".into());
    }
    let list_len = ((body[pos] as usize) << 16)
        | ((body[pos + 1] as usize) << 8)
        | body[pos + 2] as usize;
    pos += 3;
    if pos + list_len > body.len() || list_len < 3 {
        return Err("Certificate 列表长度无效".into());
    }
    let cert_len = ((body[pos] as usize) << 16)
        | ((body[pos + 1] as usize) << 8)
        | body[pos + 2] as usize;
    pos += 3;
    if pos + cert_len > body.len() {
        return Err("叶子证书长度无效".into());
    }
    Ok(body[pos..pos + cert_len].to_vec())
}

type BoxStream = std::pin::Pin<Box<dyn crate::chain::AsyncReadWrite + Send>>;
type TcpReadHalf = tokio::io::ReadHalf<BoxStream>;
type TcpWriteHalf = tokio::io::WriteHalf<BoxStream>;

/// 已建立的 REALITY TLS 应用数据流。读写半部可拆分
/// （split）：h2 等双向并发场景若共用一把锁，读 future
/// 持锁等数据会饿死写方向（互通实测 gRPC 死锁）。
pub struct RealityStream {
    tcp_read: TcpReadHalf,
    tcp_write: std::sync::Arc<tokio::sync::Mutex<TcpWriteHalf>>,
    reader: RecordReader,
    client_state: std::sync::Arc<std::sync::Mutex<RecordState>>,
    server_state: RecordState,
    /// 已解密待交付的应用数据。
    pending: Vec<u8>,
    /// 对端 close_notify / EOF。
    closed: bool,
    negotiated_alpn: Option<Vec<u8>>,
}

impl RealityStream {
    fn new(
        tcp: BoxStream,
        mut reader: RecordReader,
        client_state: RecordState,
        server_state: RecordState,
        pending: Vec<u8>,
        negotiated_alpn: Option<Vec<u8>>,
    ) -> Self {
        reader.timeout = None; // 应用数据阶段无读超时
        let (tcp_read, tcp_write) = tokio::io::split(tcp);
        Self {
            tcp_read,
            tcp_write: std::sync::Arc::new(tokio::sync::Mutex::new(
                tcp_write,
            )),
            reader,
            client_state: std::sync::Arc::new(std::sync::Mutex::new(
                client_state,
            )),
            server_state,
            pending,
            closed: false,
            negotiated_alpn,
        }
    }

    /// 拆为独立读写半部（各自 AsyncRead/AsyncWrite，
    /// tokio::io::join 组合后供 h2 等双向并发使用）。
    pub fn split(self) -> (RealityReadHalf, RealityWriteHalf) {
        let write = RealityWriteHalf {
            core: RealityWriteCore {
                tcp_write: self.tcp_write.clone(),
                client_state: self.client_state.clone(),
            },
            write_fut: None,
            write_len: 0,
            shutdown_fut: None,
        };
        let read = RealityReadHalf {
            inner: std::sync::Arc::new(tokio::sync::Mutex::new(self)),
            read_buf: Vec::new(),
            read_pos: 0,
            read_fut: None,
            eof: false,
        };
        (read, write)
    }
}

/// REALITY 流写半部核心（可克隆，供 owned future 使用）。
#[derive(Clone)]
struct RealityWriteCore {
    tcp_write: std::sync::Arc<tokio::sync::Mutex<TcpWriteHalf>>,
    client_state: std::sync::Arc<std::sync::Mutex<RecordState>>,
}

pub struct RealityWriteHalf {
    core: RealityWriteCore,
    write_fut: Option<
        std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), String>>
                    + Send,
            >,
        >,
    >,
    write_len: usize,
    shutdown_fut: Option<
        std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    >,
}

impl RealityWriteCore {
    async fn write_all_inner(&self, data: &[u8]) -> Result<(), String> {
        // 全部 record 先拼进一个缓冲再一次 write_all：
        // 此前每 16KiB 一次 tcp 锁 + timeout 定时器 +
        // write 系统调用。超时语义由「每 record 15s」
        // 变为「整批 15s」，调用方单批有界（泵批处理
        // <=256KiB 量级），不会误杀正常慢写。
        let mut out = Vec::with_capacity(data.len() + 64);
        {
            let mut state = self.client_state.lock().unwrap();
            for chunk in data.chunks(16384) {
                state.encrypt_record_into(23, chunk, &mut out)?;
            }
        }
        let mut tcp = self.tcp_write.lock().await;
        tokio::time::timeout(IO_TIMEOUT, tcp.write_all(&out))
            .await
            .map_err(|_| "发送 REALITY 应用数据超时".to_string())?
            .map_err(|e| {
                format!("发送 REALITY 应用数据失败：{e}")
            })?;
        Ok(())
    }

    async fn close_write_inner(&self) {
        let record = self
            .client_state
            .lock()
            .unwrap()
            .encrypt_record(21, &[1, 0]);
        if let Ok(record) = record {
            let mut tcp = self.tcp_write.lock().await;
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tcp.write_all(&record),
            )
            .await;
            let _ = tcp.shutdown().await;
        }
    }
}

impl tokio::io::AsyncWrite for RealityWriteHalf {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.write_fut.is_none() {
            if buf.is_empty() {
                return std::task::Poll::Ready(Ok(0));
            }
            let half = self.core.clone();
            let data = buf.to_vec();
            self.write_len = data.len();
            self.write_fut = Some(Box::pin(async move {
                half.write_all_inner(&data).await
            }));
        }
        match self.write_fut.as_mut().unwrap().as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Ok(())) => {
                self.write_fut = None;
                std::task::Poll::Ready(Ok(self.write_len))
            }
            std::task::Poll::Ready(Err(e)) => {
                self.write_fut = None;
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    e,
                )))
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.shutdown_fut.is_none() {
            let half = self.core.clone();
            self.shutdown_fut = Some(Box::pin(async move {
                half.close_write_inner().await
            }));
        }
        match self.shutdown_fut.as_mut().unwrap().as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(()) => {
                self.shutdown_fut = None;
                std::task::Poll::Ready(Ok(()))
            }
        }
    }
}

/// REALITY 流读半部（内部仍持整条流，但写方向已独立，
/// 读 future 持锁不阻塞写）。
pub struct RealityReadHalf {
    inner: std::sync::Arc<tokio::sync::Mutex<RealityStream>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_fut: Option<
        std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Option<Vec<u8>>, String>,
                    > + Send,
            >,
        >,
    >,
    eof: bool,
}

impl tokio::io::AsyncRead for RealityReadHalf {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let n = (self.read_buf.len() - self.read_pos)
                .min(buf.remaining());
            buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            return std::task::Poll::Ready(Ok(()));
        }
        if self.eof {
            return std::task::Poll::Ready(Ok(()));
        }
        if self.read_fut.is_none() {
            let inner = self.inner.clone();
            self.read_fut = Some(Box::pin(async move {
                inner.lock().await.read_chunk().await
            }));
        }
        match self.read_fut.as_mut().unwrap().as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Ok(Some(data))) => {
                self.read_fut = None;
                if data.is_empty() {
                    cx.waker().wake_by_ref();
                    return std::task::Poll::Pending;
                }
                self.read_buf = data;
                self.read_pos = 0;
                self.poll_read(cx, buf)
            }
            std::task::Poll::Ready(Ok(None)) => {
                self.read_fut = None;
                self.eof = true;
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(e)) => {
                self.read_fut = None;
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    e,
                )))
            }
        }
    }
}

impl RealityStream {
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        let half = RealityWriteCore {
            tcp_write: self.tcp_write.clone(),
            client_state: self.client_state.clone(),
        };
        half.write_all_inner(data).await
    }

    /// 读一块应用数据；None = 对端关闭。
    pub async fn read_chunk(&mut self) -> Result<Option<Vec<u8>>, String> {
        if !self.pending.is_empty() {
            return Ok(Some(std::mem::take(&mut self.pending)));
        }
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
                23 => {
                    let (content_type, content) =
                        self.server_state.decrypt_record(&header, &payload)?;
                    match content_type {
                        23 => {
                            if content.is_empty() {
                                continue;
                            }
                            return Ok(Some(content));
                        }
                        22 => {
                            // 握手消息：KeyUpdate / NewSessionTicket。
                            self.handle_post_handshake(&content).await?;
                            continue;
                        }
                        21 => {
                            // alert
                            self.closed = true;
                            if content.len() >= 2 && content[1] == 0 {
                                return Ok(None); // close_notify
                            }
                            return Err(format!(
                                "服务端 TLS alert：{:?}",
                                &content[..content.len().min(2)]
                            ));
                        }
                        other => {
                            return Err(format!(
                                "未知 TLS 内层 content type：{other}"
                            ))
                        }
                    }
                }
                21 => {
                    // 明文 alert（握手后不应出现）。
                    self.closed = true;
                    return Ok(None);
                }
                20 => continue, // change_cipher_spec 兼容忽略
                other => {
                    return Err(format!("未知 TLS record type：{other}"))
                }
            }
        }
    }

    async fn handle_post_handshake(
        &mut self,
        content: &[u8],
    ) -> Result<(), String> {
        let mut pos = 0usize;
        while pos + 4 <= content.len() {
            let msg_type = content[pos];
            let len = ((content[pos + 1] as usize) << 16)
                | ((content[pos + 2] as usize) << 8)
                | content[pos + 3] as usize;
            pos += 4;
            if pos + len > content.len() {
                return Err("握手后消息被截断".into());
            }
            let body = &content[pos..pos + len];
            pos += len;
            match msg_type {
                24 => {
                    // KeyUpdate
                    self.server_state.update_secret();
                    if !body.is_empty() && body[0] == 1 {
                        // request_update：回 KeyUpdate 并更新发送密钥。
                        let record = {
                            let mut state =
                                self.client_state.lock().unwrap();
                            let record =
                                state.encrypt_record(22, &[24, 0, 0, 1, 0])?;
                            state.update_secret();
                            record
                        };
                        let mut tcp = self.tcp_write.lock().await;
                        let _ = tcp.write_all(&record).await;
                    }
                }
                4 => {} // NewSessionTicket 忽略（不做 resumption）
                _ => {}
            }
        }
        Ok(())
    }

    pub async fn close_write(&mut self) {
        let half = RealityWriteCore {
            tcp_write: self.tcp_write.clone(),
            client_state: self.client_state.clone(),
        };
        half.close_write_inner().await;
    }

    pub fn cancel(&mut self) {
        self.closed = true;
    }
}

/// 认证失败时的简化 spider：按协商 ALPN 发一个 GET 请求借用
/// 站点 spx 路径，短暂读取后关闭，模拟浏览器访问后报错。
async fn spider(
    stream: &mut RealityStream,
    server_name: &str,
    spider_x: &str,
) {
    let path = if spider_x.is_empty() {
        "/"
    } else if spider_x.starts_with('/') {
        spider_x
    } else {
        return;
    };
    // spx 可带参数段（path#... 或 path?query），只取路径部分发送。
    let path = path.split('#').next().unwrap_or("/");
    let is_h2 = stream
        .negotiated_alpn
        .as_deref()
        .map(|a| a == b"h2")
        .unwrap_or(false);
    if is_h2 {
        // HTTP/2 client preface + SETTINGS + HEADERS(GET) 最小帧。
        let mut out = Vec::new();
        out.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        out.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]); // SETTINGS 空
        // HPACK: :method GET(0x82) :scheme https(0x87)
        // :path 与 :authority 用 literal without indexing。
        let mut block = vec![0x82u8, 0x87];
        block.push(0x04); // :path literal, name index 4
        block.push(path.len() as u8);
        block.extend_from_slice(path.as_bytes());
        block.push(0x01); // :authority literal, name index 1
        block.push(server_name.len() as u8);
        block.extend_from_slice(server_name.as_bytes());
        let len = block.len();
        out.extend_from_slice(&[
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
            1,    // HEADERS
            0x05, // END_STREAM | END_HEADERS
            0, 0, 0, 1,
        ]);
        out.extend_from_slice(&block);
        let _ = stream.write_all(&out).await;
    } else {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {server_name}\r\n\
             User-Agent: Mozilla/5.0\r\nAccept: */*\r\n\
             Connection: close\r\n\r\n"
        );
        let _ = stream.write_all(req.as_bytes()).await;
    }
    // 短暂读取响应后关闭（不无限等待）。
    let _ = tokio::time::timeout(
        Duration::from_millis(800),
        stream.read_chunk(),
    )
    .await;
    stream.close_write().await;
}

/// REALITY 完整握手：TCP 已连接时调用。
pub async fn reality_handshake<S>(
    tcp: S,
    params: &RealityParams,
) -> Result<RealityStream, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
{
    let mut tcp: std::pin::Pin<Box<dyn crate::chain::AsyncReadWrite + Send>> =
        Box::pin(tcp);
    let mut built = build_client_hello(params)?;
    let mut reader = RecordReader::new();
    // 首个 ServerHello / HelloRetryRequest（RFC 8446 §4.1.4）：
    // HRR 时以被选组 key_share + cookie 重发 CH2，transcript
    // 以 message_hash(CH1) 合成消息替换 CH1。REALITY
    // session_id 以同一 authKey/random 对 CH2 重新密封；
    // 被选组非 X25519/MLKEM 时 CH2 不含经典份额，服务端
    // 须以 CH1 份额派生 authKey（Xray 行为未实测，如实标注）。
    let mut transcript_prefix: Vec<u8> = Vec::new();
    let (sh, server_hello_msg) = loop {
        let mut record = vec![22u8, 0x03, 0x01];
        record.extend_from_slice(&(built.message.len() as u16).to_be_bytes());
        record.extend_from_slice(&built.message);
        tokio::time::timeout(IO_TIMEOUT, tcp.write_all(&record))
            .await
            .map_err(|_| "发送 ClientHello 超时".to_string())?
            .map_err(|e| format!("发送 ClientHello 失败：{e}"))?;
        let server_hello_msg = loop {
            let (header, payload) = reader
                .read_record(&mut tcp)
                .await?
                .ok_or("服务端在 ServerHello 前关闭连接")?;
            match header[0] {
                22 => break payload,
                20 => continue,
                21 => {
                    return Err(format!(
                        "服务端 TLS alert（握手阶段）：{:?}",
                        &payload[..payload.len().min(2)]
                    ))
                }
                other => {
                    return Err(format!(
                        "ServerHello 阶段收到未知 record type：{other}"
                    ))
                }
            }
        };
        let sh = parse_server_hello(&server_hello_msg, &built.session_id)?;
        if !sh.is_hrr {
            break (sh, server_hello_msg);
        }
        if !transcript_prefix.is_empty() {
            return Err("服务端连续要求 HelloRetryRequest".into());
        }
        // message_hash 合成消息：type=254, len=hash_len,
        // body=Hash(CH1)（hash 由 HRR 选定套件决定）。
        let hash = sh.cipher.hash(&built.message);
        transcript_prefix.push(254);
        transcript_prefix.extend_from_slice(&[
            0,
            0,
            hash.len() as u8,
        ]);
        transcript_prefix.extend_from_slice(&hash);
        transcript_prefix.extend_from_slice(&server_hello_msg);
        let (message, session_id) = build_hello_message(
            &mut built,
            &params.hello_params(),
            &[sh.group],
            sh.cookie.as_deref(),
        )?;
        built.message = message;
        built.session_id = session_id;
        // CCS（middlebox compat）：CH2 前发 change_cipher_spec。
        let _ = tcp.write_all(&[20, 0x03, 0x03, 0, 1, 1]).await;
    };
    let cipher = sh.cipher;
    let shared = shared_secret(&mut built, sh.group, &sh.key_share)?;

    // 密钥调度（RFC 8446 §7.1，无 PSK）。
    let hash_len = cipher.hash_len();
    let zeros = vec![0u8; hash_len];
    let early_secret = cipher.hkdf_extract(&zeros, &zeros);
    let derived = cipher.derive_secret(
        &early_secret,
        "derived",
        &cipher.empty_hash(),
    );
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
    let mut server_hs_state = RecordState::new(cipher, server_hs_secret.clone());
    let mut client_hs_state = RecordState::new(cipher, client_hs_secret);

    // 解密服务端握手飞行：EE / Certificate / CertificateVerify /
    // Finished。消息可跨 record 分片/粘连，增量拼装。
    let mut flight_buf: Vec<u8> = Vec::new();
    let mut negotiated_alpn: Option<Vec<u8>> = None;
    let mut cert_public_key: Option<[u8; 32]> = None;
    let mut cert_verified = false;
    let mut server_finished_ok = false;
    let mut transcript_before_cert_verify: Vec<u8> = Vec::new();
    while !server_finished_ok {
        // 先消费 flight_buf 中完整消息。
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
                    // EncryptedExtensions：取 ALPN。
                    negotiated_alpn = parse_ee_alpn(body);
                    transcript.extend_from_slice(&message);
                }
                11 => {
                    let der = parse_certificate_message(body)?;
                    let (public_key, signature, first_extension) =
                        parse_ed25519_cert(&der)?;
                    if !verify_cert_hmac(
                        &built.auth_key,
                        &public_key,
                        &signature,
                    ) {
                        // 认证失败：先建流做 spider，再报错。
                        let mut stream = finish_stream_for_spider(
                            tcp,
                            reader,
                            cipher,
                            &handshake_secret,
                            &transcript,
                            &message,
                            negotiated_alpn.take(),
                        );
                        spider(&mut stream, &params.server_name, &params.spider_x)
                            .await;
                        return Err(
                            "REALITY 服务端认证失败：证书 HMAC 不符\
                             （pbk/sid/sni 可能错误，或对端不是 REALITY 服务端）"
                                .into(),
                        );
                    }
                    // ML-DSA-65 额外签名（配置公钥时
                    // fail-closed）：签名在证书首个扩展，
                    // 消息为 HMAC-SHA512(authKey, 公钥 ||
                    // ClientHello原始 || ServerHello原始)。
                    // HRR 时取最终 CH2/SH2 原始消息（与
                    // 公开客户端 hs.clientHello/serverHello
                    // 口径一致）。
                    if let Some(verify_key) = &params.mldsa65_verify {
                        let signature_bytes = first_extension
                            .as_deref()
                            .ok_or(
                                "REALITY 服务端证书无 ML-DSA-65 签名扩展（已配置 reality-mldsa65-verify，服务端可能未启用 mldsa65Seed）",
                            )?;
                        let signed = crate::reality::mldsa65_signed_message(
                            &built.auth_key,
                            &public_key,
                            &built.message,
                            &server_hello_msg,
                        );
                        crate::reality::verify_mldsa65(
                            verify_key,
                            &signed,
                            signature_bytes,
                        )?;
                    }
                    cert_public_key = Some(public_key);
                    transcript.extend_from_slice(&message);
                    transcript_before_cert_verify = transcript.clone();
                }
                15 => {
                    // CertificateVerify
                    let public_key = cert_public_key
                        .ok_or("CertificateVerify 先于 Certificate 到达")?;
                    if body.len() < 4 {
                        return Err("CertificateVerify 被截断".into());
                    }
                    let scheme =
                        u16::from_be_bytes(body[0..2].try_into().unwrap());
                    if scheme != 0x0807 {
                        return Err(format!(
                            "CertificateVerify 签名算法非 Ed25519：{scheme:#06x}"
                        ));
                    }
                    let sig_len =
                        u16::from_be_bytes(body[2..4].try_into().unwrap())
                            as usize;
                    if 4 + sig_len != body.len() || sig_len != 64 {
                        return Err("CertificateVerify 签名长度无效".into());
                    }
                    let mut signed = vec![0x20u8; 64];
                    signed.extend_from_slice(
                        b"TLS 1.3, server CertificateVerify",
                    );
                    signed.push(0);
                    signed.extend_from_slice(
                        &cipher.hash(&transcript_before_cert_verify),
                    );
                    let verifying_key =
                        ed25519_dalek::VerifyingKey::from_bytes(&public_key)
                            .map_err(|_| "证书 Ed25519 公钥无效".to_string())?;
                    let signature = ed25519_dalek::Signature::from_bytes(
                        body[4..].try_into().unwrap(),
                    );
                    use ed25519_dalek::Verifier;
                    verifying_key
                        .verify(&signed, &signature)
                        .map_err(|_| {
                            "CertificateVerify Ed25519 签名校验失败"
                                .to_string()
                        })?;
                    cert_verified = true;
                    transcript.extend_from_slice(&message);
                }
                20 => {
                    // Finished
                    if !cert_verified {
                        return Err(
                            "服务端 Finished 先于证书校验完成到达".into()
                        );
                    }
                    let expected = cipher.finished_verify_data(
                        &server_hs_secret,
                        &cipher.hash(&transcript),
                    );
                    if body != expected.as_slice() {
                        return Err("服务端 Finished verify_data 不符".into());
                    }
                    transcript.extend_from_slice(&message);
                    server_finished_ok = true;
                }
                13 => {
                    return Err(
                        "服务端要求客户端证书（CertificateRequest），REALITY 不应出现"
                            .into(),
                    )
                }
                other => {
                    return Err(format!("未知服务端握手消息类型：{other}"))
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
            .ok_or("服务端在握手完成前关闭连接")?;
        match header[0] {
            23 => {
                let (content_type, content) =
                    server_hs_state.decrypt_record(&header, &payload)?;
                if content_type != 22 {
                    return Err(format!(
                        "握手飞行内层类型非 handshake：{content_type}"
                    ));
                }
                flight_buf.extend_from_slice(&content);
            }
            20 => continue,
            21 => {
                return Err(format!(
                    "服务端 TLS alert（握手阶段）：{:?}",
                    &payload[..payload.len().min(2)]
                ))
            }
            other => {
                return Err(format!("握手阶段未知 record type：{other}"))
            }
        }
    }

    // 主密钥与应用流量密钥（transcript 到服务端 Finished）。
    let derived2 = cipher.derive_secret(
        &handshake_secret,
        "derived",
        &cipher.empty_hash(),
    );
    let master_secret = cipher.hkdf_extract(&derived2, &zeros);
    let transcript_hash = cipher.hash(&transcript);
    let client_app_secret = cipher.derive_secret(
        &master_secret,
        "c ap traffic",
        &transcript_hash,
    );
    let server_app_secret = cipher.derive_secret(
        &master_secret,
        "s ap traffic",
        &transcript_hash,
    );

    // 客户端 Finished（transcript 到服务端 Finished 为止）。
    let client_verify = cipher.finished_verify_data(
        &client_hs_state.secret.clone(),
        &transcript_hash,
    );
    let mut finished_msg = vec![20u8, 0, 0, client_verify.len() as u8];
    finished_msg.extend_from_slice(&client_verify);
    let record = client_hs_state.encrypt_record(22, &finished_msg)?;
    tokio::time::timeout(IO_TIMEOUT, tcp.write_all(&record))
        .await
        .map_err(|_| "发送客户端 Finished 超时".to_string())?
        .map_err(|e| format!("发送客户端 Finished 失败：{e}"))?;

    Ok(RealityStream::new(
        tcp,
        reader,
        RecordState::new(cipher, client_app_secret),
        RecordState::new(cipher, server_app_secret),
        flight_buf,
        negotiated_alpn,
    ))
}

/// 认证失败时为 spider 临时组装应用流（密钥调度照常推进，
/// 仅用于向借用站点发请求，不交付代理数据）。
fn finish_stream_for_spider(
    tcp: std::pin::Pin<Box<dyn crate::chain::AsyncReadWrite + Send>>,
    reader: RecordReader,
    cipher: Cipher,
    handshake_secret: &[u8],
    transcript: &[u8],
    cert_message: &[u8],
    negotiated_alpn: Option<Vec<u8>>,
) -> RealityStream {
    // spider 只需能发应用数据；服务端（真实站点）握手密钥
    // 与此处推导一致的前提是它完成了标准 TLS1.3 握手。
    // 证书消息之后还有 CertVerify/Finished 未读，spider 发出
    // 的请求可能被真实站点忽略——尽力而为，不保证。
    let hash_len = cipher.hash_len();
    let zeros = vec![0u8; hash_len];
    let derived = cipher.derive_secret(
        handshake_secret,
        "derived",
        &cipher.empty_hash(),
    );
    let master_secret = cipher.hkdf_extract(&derived, &zeros);
    let mut full_transcript = transcript.to_vec();
    full_transcript.extend_from_slice(cert_message);
    let transcript_hash = cipher.hash(&full_transcript);
    let client_app_secret = cipher.derive_secret(
        &master_secret,
        "c ap traffic",
        &transcript_hash,
    );
    let server_app_secret = cipher.derive_secret(
        &master_secret,
        "s ap traffic",
        &transcript_hash,
    );
    RealityStream::new(
        tcp,
        reader,
        RecordState::new(cipher, client_app_secret),
        RecordState::new(cipher, server_app_secret),
        Vec::new(),
        negotiated_alpn,
    )
}

pub(crate) fn parse_ee_alpn(body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 2 {
        return None;
    }
    let total = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let end = (2 + total).min(body.len());
    while pos + 4 <= end {
        let id = u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap());
        let len =
            u16::from_be_bytes(body[pos + 2..pos + 4].try_into().unwrap())
                as usize;
        pos += 4;
        if pos + len > end {
            return None;
        }
        if id == 16 {
            let data = &body[pos..pos + len];
            if data.len() >= 3 {
                let list_len =
                    u16::from_be_bytes(data[0..2].try_into().unwrap())
                        as usize;
                if 2 + list_len <= data.len() && list_len >= 1 {
                    let proto_len = data[2] as usize;
                    if 3 + proto_len <= data.len() {
                        return Some(data[3..3 + proto_len].to_vec());
                    }
                }
            }
            return None;
        }
        pos += len;
    }
    None
}

impl crate::chain::ChunkStream for RealityStream {
    fn read_chunk(
        &mut self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Option<Vec<u8>>, String>,
                > + Send
                + '_,
        >,
    > {
        Box::pin(async move { self.read_chunk().await })
    }
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>,
    > {
        Box::pin(async move { self.write_all(data).await })
    }
    fn close_write(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>>
    {
        Box::pin(async move { self.close_write().await })
    }
}

/// 经 VLESS+REALITY 节点建连到目标（underlying 前置用；
/// 返回流已剥离 VLESS 响应头，剩余初始数据在 pending）。
pub async fn connect_vless_stream(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<RealityStream, String> {
    if cfg.transport.eq_ignore_ascii_case("grpc") {
        return Err(
            "underlying-proxy 前置为 REALITY+gRPC 时链式未实现".into(),
        );
    }
    let uuid = parse_uuid(&cfg.uuid)
        .ok_or_else(|| "vless 节点缺少有效 uuid".to_string())?;
    let params = reality_params(cfg)?;
    let tcp = crate::chain::dial_tcp(cfg, &cfg.host, cfg.port).await?;
    let mut stream = reality_handshake(tcp, &params).await?;
    let (flow, _) = normalize_flow(&cfg.flow)?;
    if flow == "xtls-rprx-vision" {
        return Err(
            "underlying-proxy 前置为 Vision flow 时链式未实现（padding 层）"
                .into(),
        );
    }
    let header = vless_header(&uuid, flow, 1, target_host, target_port)?;
    stream.write_all(&header).await?;
    // 剥离 VLESS 响应头。
    let mut buf: Vec<u8> = Vec::new();
    loop {
        if buf.len() >= 2 {
            let addon_len = buf[1] as usize;
            if buf.len() >= 2 + addon_len {
                if buf[0] != 0 {
                    return Err(format!("VLESS 响应 version 不符：{}", buf[0]));
                }
                let rest = buf.split_off(2 + addon_len);
                if !rest.is_empty() {
                    let mut pending = rest;
                    pending.extend_from_slice(&stream.pending);
                    stream.pending = pending;
                }
                return Ok(stream);
            }
        }
        match stream.read_chunk().await? {
            None => return Err("vless 前置在响应头前关闭".into()),
            Some(data) => buf.extend_from_slice(&data),
        }
    }
}

// MARK: VLESS over REALITY 对接

fn vless_header(
    uuid: &[u8; 16],
    flow: &str,
    command: u8,
    target_host: &str,
    target_port: u16,
) -> Result<Vec<u8>, String> {
    let mut header = vec![0u8];
    header.extend_from_slice(uuid);
    let addon = encode_addon(flow);
    header.push(addon.len() as u8);
    header.extend_from_slice(&addon);
    header.push(command); // 1=TCP / 2=UDP
    header.extend_from_slice(&target_port.to_be_bytes());
    if let Ok(ip) = target_host.parse::<std::net::Ipv4Addr>() {
        header.push(1);
        header.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = target_host.parse::<std::net::Ipv6Addr>() {
        header.push(3);
        header.extend_from_slice(&ip.octets());
    } else {
        if target_host.is_empty() || target_host.len() > 255 {
            return Err(format!(
                "vless 目标主机名长度非法：{} 字节",
                target_host.len()
            ));
        }
        header.push(2);
        header.push(target_host.len() as u8);
        header.extend_from_slice(target_host.as_bytes());
    }
    Ok(header)
}

/// flow 配置规范化：返回 (线格式 flow, 是否放行 UDP/443)。
/// xtls-rprx-vision-udp443 是 Xray 客户端本地策略，线格式
/// addon 仍为 xtls-rprx-vision；未知 flow 明确报错。
/// NodeConfig::parse 已放行 -udp443（config.rs），
/// 此处规范化为线格式 flow，避免静默发错 addon。
fn normalize_flow(flow: &str) -> Result<(&'static str, bool), String> {
    match flow.to_ascii_lowercase().as_str() {
        "" => Ok(("", true)),
        "xtls-rprx-vision" => Ok(("xtls-rprx-vision", false)),
        "xtls-rprx-vision-udp443" => Ok(("xtls-rprx-vision", true)),
        other => Err(format!(
            "vless flow={other} 未实现（仅 xtls-rprx-vision / xtls-rprx-vision-udp443）"
        )),
    }
}

/// VLESS UDP 的 flow 校验：Vision 仅 TCP 走 padding，UDP
/// 数据报为普通长度前缀格式（addon 仍带 flow）；plain
/// vision 按 Xray 语义拦截 UDP/443，-udp443 变体放行。
/// 返回线格式 flow。
fn check_udp_flow(flow: &str, target_port: u16) -> Result<&'static str, String> {
    let (wire_flow, allow_udp443) = normalize_flow(flow)?;
    if wire_flow == "xtls-rprx-vision" && !allow_udp443 && target_port == 443 {
        return Err(
            "flow=xtls-rprx-vision 按 Xray 语义拦截 UDP/443\
             （QUIC 回退 TCP）；需放行请用 flow=xtls-rprx-vision-udp443"
                .into(),
        );
    }
    Ok(wire_flow)
}

/// VLESS UDP 数据报帧：2 字节大端长度 + payload。
fn encode_udp_datagram(payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > 65535 {
        return Err(format!(
            "vless UDP 数据报过长：{} 字节（上限 65535）",
            payload.len()
        ));
    }
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// VLESS UDP 增量解码：先剥离响应头 version+addonLen+addon，
/// 之后逐帧交付长度前缀数据报（零长帧为合法零长数据报）。
struct VlessUdpDecoder {
    buffer: Vec<u8>,
    response_stripped: bool,
}

impl VlessUdpDecoder {
    fn new() -> Self {
        Self {
            buffer: Vec::new(),
            response_stripped: false,
        }
    }

    fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        self.buffer.extend_from_slice(data);
        let mut frames = Vec::new();
        loop {
            if !self.response_stripped {
                let Some(&version) = self.buffer.first() else {
                    break;
                };
                if version != 0 {
                    return Err(format!(
                        "VLESS 响应 version 不符：{version}"
                    ));
                }
                if self.buffer.len() < 2 {
                    break;
                }
                let addon_len = self.buffer[1] as usize;
                if self.buffer.len() < 2 + addon_len {
                    break;
                }
                self.buffer.drain(..2 + addon_len);
                self.response_stripped = true;
                continue;
            }
            if self.buffer.len() < 2 {
                break;
            }
            let length =
                u16::from_be_bytes([self.buffer[0], self.buffer[1]])
                    as usize;
            if self.buffer.len() < 2 + length {
                break;
            }
            frames.push(self.buffer[2..2 + length].to_vec());
            self.buffer.drain(..2 + length);
        }
        Ok(frames)
    }

    /// 流结束时校验无半截响应头/帧残留；无任何字节即关闭
    /// 按正常 EOF 处理（与 Swift VLESSUDPFrameDecoder 一致）。
    fn finish(&self) -> Result<(), String> {
        if self.buffer.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "VLESS UDP 流被截断（残留 {} 字节）",
                self.buffer.len()
            ))
        }
    }
}

fn reality_params(cfg: &NodeConfig) -> Result<RealityParams, String> {
    Ok(RealityParams {
        // REALITY SNI 必填且不得 off（config 校验拦截）。
        server_name: cfg
            .sni_name()
            .ok_or("vless REALITY 不支持 sni=off")?
            .to_string(),
        public_key: parse_public_key(&cfg.reality_pbk)
            .map_err(|e| e.to_string())?,
        short_id: parse_short_id(&cfg.reality_sid)
            .map_err(|e| e.to_string())?,
        // 显式 fp 优先；空时按 client-fingerprint 映射
        // （auto/apple/none→safari，chromium→chrome）。
        fingerprint: cfg.reality_fp_effective(),
        spider_x: cfg.reality_spx.clone(),
        // ALPN 显式优先；缺省浏览器口径 h2,http/1.1
        // （REALITY 下 fingerprint=none 按 auto）。
        alpn: if cfg.alpn.is_empty() {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            cfg.alpn
                .iter()
                .map(|s| s.as_bytes().to_vec())
                .collect()
        },
        mldsa65_verify: if cfg.reality_mldsa65_verify.trim().is_empty() {
            None
        } else {
            Some(crate::config::decode_mldsa65_verify(
                &cfg.reality_mldsa65_verify,
            )?)
        },
    })
}


/// VLESS+REALITY+gRPC 组合：REALITY 握手（ALPN h2）后
/// HTTP/2 单 stream 双向 gRPC（gun/multiMode、gzip 协商），
/// VLESS 请求头与数据装 Hunk/MultiHunk 消息。
async fn run_tcp_grpc(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<StreamCmd>,
) {
    let result = async {
        let uuid = parse_uuid(&cfg.uuid)
            .ok_or_else(|| "vless 节点缺少有效 uuid".to_string())?;
        let mode = crate::proto_ext::GrpcMode::parse(&cfg.grpc_mode)?;
        let path = crate::proto_ext::grpc_path(&cfg.grpc_service_name, mode)?;
        let mut params = reality_params(&cfg)?;
        if cfg.alpn.is_empty() {
            params.alpn = vec![b"h2".to_vec()];
        } else if !cfg.alpn.iter().any(|a| a == "h2") {
            return Err(
                "vless REALITY gRPC 要求 alpn 包含 h2".into(),
            );
        }
        let tcp = crate::chain::dial_tcp(&cfg, &cfg.host, cfg.port).await?;
        let stream = reality_handshake(tcp, &params).await?;
        if let Some(alpn) = stream.negotiated_alpn() {
            if alpn != b"h2" {
                return Err(format!(
                    "REALITY+gRPC 服务端 ALPN 不是 h2（{}）",
                    String::from_utf8_lossy(alpn)
                ));
            }
        }
        let (read_half, write_half) = stream.split();
        let io = tokio::io::join(read_half, write_half);
        let (mut send_request, connection) =
            crate::tls_client::h2_client_builder().handshake(io)
                .await
                .map_err(|e| format!("gRPC HTTP/2 握手失败：{e}"))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut builder = http::Request::builder()
            .method("POST")
            .uri(format!("https://{}{}", cfg.host_header_name(), path))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .header("user-agent", "grpc-go/1.64.0");
        if cfg.grpc_compression {
            builder = builder
                .header("grpc-encoding", "gzip")
                .header("grpc-accept-encoding", "gzip");
        } else {
            builder = builder.header("grpc-accept-encoding", "gzip, identity");
        }
        let request = builder
            .body(())
            .map_err(|e| format!("构造 gRPC 请求失败：{e}"))?;
        let (response, mut send_stream) = send_request
            .send_request(request, false)
            .map_err(|e| format!("发送 gRPC 请求失败：{e}"))?;
        let header = vless_header(&uuid, "", 1, &target_host, target_port)?;
        let first = crate::proto_ext::grpc_encode_message(
            &crate::proto_ext::grpc_encode_hunk(mode, &[&header]),
            cfg.grpc_compression,
        );
        send_stream
            .send_data(bytes::Bytes::from(first), false)
            .map_err(|e| format!("gRPC 发送 VLESS 头失败：{e}"))?;
        // Xray gRPC 服务端在收到首包数据前不回响应头（互通实测：
        // 等响应头再 Connected 会与「等 Connected 才发数据」的
        // 调用方死锁）。故先报 Connected，响应头在主循环里异步等；
        // 状态非 200 / 出错再经 Error 上报。
        let (resp_tx, mut resp_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _ = resp_tx.send(response.await);
        });
        let mut recv_stream: Option<h2::RecvStream> = None;
        sink(conn_id, Event::Connected);
        let mut decoder = crate::proto_ext::GrpcMessageDecoder::new();
        let mut response_buf: Vec<u8> = Vec::new();
        let mut response_stripped = false;
        let mut write_closed = false;
        // 待发 wire 字节：发送不得阻塞 select 主循环等流控容量，
        // 否则响应头/回程数据无人处理、双向窗口耗尽死锁（互通
        // 实测）。容量就绪经 select 分支唤醒后继续 flush。
        let mut out_buf = bytes::BytesMut::new();
        let mut end_sent = false;
        loop {
            if !out_buf.is_empty() {
                send_stream.reserve_capacity(out_buf.len());
                let capacity = send_stream.capacity();
                if capacity > 0 {
                    let take = capacity.min(out_buf.len());
                    let chunk = out_buf.split_to(take).freeze();
                    send_stream
                        .send_data(chunk, false)
                        .map_err(|e| format!("gRPC 发送失败：{e}"))?;
                }
            }
            if write_closed && out_buf.is_empty() && !end_sent {
                end_sent = true;
                let _ = send_stream.send_data(bytes::Bytes::new(), true);
            }
            tokio::select! {
                cmd = rx.recv(), if !write_closed => {
                    match cmd {
                        Some(StreamCmd::Data(data)) => {
                            if !data.is_empty() {
                                // multiMode：一批已排队数据合并为
                                // 一条 MultiHunk 消息多块。
                                let mut chunks = vec![data];
                                if mode == crate::proto_ext::GrpcMode::Multi {
                                    while let Ok(extra) = rx.try_recv() {
                                        match extra {
                                            StreamCmd::Data(d) => chunks.push(d),
                                            StreamCmd::CloseWrite => {
                                                write_closed = true;
                                                break;
                                            }
                                            StreamCmd::Cancel => return Ok(()),
                                        }
                                    }
                                }
                                let refs: Vec<&[u8]> =
                                    chunks.iter().map(|c| c.as_slice()).collect();
                                let wire = crate::proto_ext::grpc_encode_message(
                                    &crate::proto_ext::grpc_encode_hunk(mode, &refs),
                                    cfg.grpc_compression,
                                );
                                out_buf.extend_from_slice(&wire);
                                if !write_closed && rx.is_empty() {
                                    sink(conn_id, Event::Writable);
                                }
                            }
                        }
                        Some(StreamCmd::CloseWrite) => {
                            write_closed = true;
                        }
                        Some(StreamCmd::Cancel) | None => return Ok(()),
                    }
                }
                capacity = futures::future::poll_fn(|cx| {
                    send_stream.poll_capacity(cx)
                }), if !out_buf.is_empty() => {
                    match capacity {
                        Some(Ok(_)) => {}
                        Some(Err(e)) => {
                            return Err(format!("gRPC 流控失败：{e}"));
                        }
                        None => return Err("gRPC 流已关闭".into()),
                    }
                }
                resp = &mut resp_rx, if recv_stream.is_none() => {
                    match resp {
                        Ok(Ok(response)) => {
                            if response.status().as_u16() != 200 {
                                return Err(format!(
                                    "gRPC HTTP 状态 {}（服务端可能不支持 gRPC 传输或路径错误）",
                                    response.status()
                                ));
                            }
                            recv_stream = Some(response.into_body());
                        }
                        Ok(Err(e)) => {
                            return Err(format!("gRPC 响应失败：{e}"));
                        }
                        Err(_) => {
                            return Err("gRPC 响应通道关闭".into());
                        }
                    }
                }
                data = async {
                    match recv_stream.as_mut() {
                        Some(stream) => stream.data().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match data {
                        Some(Ok(bytes)) => {
                            let len = bytes.len();
                            if let Some(stream) = recv_stream.as_mut() {
                                let _ = stream
                                    .flow_control()
                                    .release_capacity(len);
                            }
                            for chunk in decoder.feed(&bytes)? {
                                let mut payload = chunk;
                                if !response_stripped {
                                    response_buf.extend_from_slice(&payload);
                                    if response_buf.len() < 2 {
                                        continue;
                                    }
                                    let addon_len = response_buf[1] as usize;
                                    if response_buf.len() < 2 + addon_len {
                                        continue;
                                    }
                                    if response_buf[0] != 0 {
                                        return Err(format!(
                                            "VLESS 响应 version 不符：{}",
                                            response_buf[0]
                                        ));
                                    }
                                    payload =
                                        response_buf.split_off(2 + addon_len);
                                    response_buf.clear();
                                    response_stripped = true;
                                }
                                if !payload.is_empty() {
                                    sink(conn_id, Event::Data(bytes::Bytes::from(payload)));
                                }
                            }
                        }
                        Some(Err(e)) => {
                            return Err(format!("gRPC 接收失败：{e}"));
                        }
                        None => {
                            // trailers grpc-status 校验。
                            if let Ok(Some(trailers)) = recv_stream
                                .as_mut()
                                .expect("recv_stream 已就绪")
                                .trailers()
                                .await
                            {
                                if let Some(status) =
                                    trailers.get("grpc-status")
                                {
                                    if status != "0" {
                                        return Err(format!(
                                            "gRPC 状态 {}",
                                            status.to_str().unwrap_or("?")
                                        ));
                                    }
                                }
                            }
                            sink(conn_id, Event::Closed);
                            return Ok(());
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

/// VLESS+REALITY TCP 连接任务（Manager 分派，事件模型同 Snell）。
pub async fn run_tcp(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<StreamCmd>,
) {
    if cfg.transport.eq_ignore_ascii_case("grpc")
        || cfg.transport.eq_ignore_ascii_case("gun")
    {
        run_tcp_grpc(sink, conn_id, cfg, target_host, target_port, rx).await;
        return;
    }
    let result = async {
        let uuid = parse_uuid(&cfg.uuid)
            .ok_or_else(|| "vless 节点缺少有效 uuid".to_string())?;
        let params = reality_params(&cfg)?;
        let tcp = crate::chain::dial_tcp(&cfg, &cfg.host, cfg.port).await?;
        let mut stream = reality_handshake(tcp, &params).await?;
        let (flow, _) = normalize_flow(&cfg.flow)?;
        let header =
            vless_header(&uuid, flow, 1, &target_host, target_port)?;
        stream.write_all(&header).await?;
        sink(conn_id, Event::Connected);

        let vision = flow == "xtls-rprx-vision";
        let mut encoder = VisionEncoder::new(uuid);
        let mut decoder = VisionDecoder::new(uuid);
        // VLESS 响应头剥离状态。
        let mut response_buf: Vec<u8> = Vec::new();
        let mut response_stripped = false;
        let mut write_closed = false;
        loop {
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(StreamCmd::Data(data)) => {
                            if !write_closed && !data.is_empty() {
                                let wire = if vision {
                                    encoder.encode(&data)
                                } else {
                                    data
                                };
                                stream.write_all(&wire).await?;
                                if rx.is_empty() {
                                    sink(conn_id, Event::Writable);
                                }
                            }
                        }
                        Some(StreamCmd::CloseWrite) => {
                            if vision && !write_closed {
                                let tail = encoder.finish();
                                if !tail.is_empty() {
                                    let _ = stream.write_all(&tail).await;
                                }
                            }
                            write_closed = true;
                            stream.close_write().await;
                        }
                        Some(StreamCmd::Cancel) | None => {
                            stream.cancel();
                            return Ok(());
                        }
                    }
                }
                chunk = stream.read_chunk() => {
                    match chunk? {
                        None => {
                            sink(conn_id, Event::Closed);
                            return Ok(());
                        }
                        Some(data) => {
                            let mut payload = data;
                            if !response_stripped {
                                response_buf.extend_from_slice(&payload);
                                if response_buf.len() < 2 {
                                    continue;
                                }
                                let version = response_buf[0];
                                let addon_len = response_buf[1] as usize;
                                if response_buf.len() < 2 + addon_len {
                                    continue;
                                }
                                if version != 0 {
                                    return Err(format!(
                                        "VLESS 响应 version 不符：{version}"
                                    ));
                                }
                                payload = response_buf
                                    .split_off(2 + addon_len);
                                response_buf.clear();
                                response_stripped = true;
                                if payload.is_empty() {
                                    continue;
                                }
                            }
                            let out = if vision {
                                decoder.feed(&payload)
                                    .map_err(|e| e.to_string())?
                            } else {
                                payload
                            };
                            if !out.is_empty() {
                                sink(conn_id, Event::Data(bytes::Bytes::from(out)));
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

/// XUDP（Mux.Cool Single XUDP）帧编码：Vision flow 的 UDP
/// 不能用 VLESS cmd=2（Xray 服务端明确拒绝，互通实测），
/// 须以 TCP 请求 v1.mux.cool:9527 + Vision padding 承载
/// mux 帧。帧格式（Project X Mux.Cool 公开规范）：
/// meta_len u16BE || ID u16BE(0) || status(New=1/Keep=2) ||
/// option(0x01=有数据) || network(0x02=UDP) || port u16BE ||
/// addr_type(1=v4/2=domain/3=v6) || addr || [New 时
/// GlobalID 8B] || data_len u16BE || data。
pub fn xudp_encode_frame(
    first: bool,
    target_host: &str,
    target_port: u16,
    global_id: &[u8; 8],
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if payload.len() > u16::MAX as usize {
        return Err("XUDP 数据报过大".into());
    }
    let mut meta = Vec::new();
    meta.extend_from_slice(&0u16.to_be_bytes()); // Single XUDP ID=0
    meta.push(if first { 0x01 } else { 0x02 });
    meta.push(0x01); // OptionData
    meta.push(0x02); // UDP
    meta.extend_from_slice(&target_port.to_be_bytes());
    if let Ok(ip) = target_host.parse::<std::net::Ipv4Addr>() {
        meta.push(1);
        meta.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = target_host.parse::<std::net::Ipv6Addr>() {
        meta.push(3);
        meta.extend_from_slice(&ip.octets());
    } else {
        if target_host.is_empty() || target_host.len() > 255 {
            return Err("XUDP 目标主机名长度非法".into());
        }
        meta.push(2);
        meta.push(target_host.len() as u8);
        meta.extend_from_slice(target_host.as_bytes());
    }
    if first {
        meta.extend_from_slice(global_id);
    }
    let mut out = Vec::with_capacity(2 + meta.len() + 2 + payload.len());
    out.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    out.extend_from_slice(&meta);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// XUDP/mux 帧增量解码器：输出每个带数据帧的 payload。
#[derive(Default)]
pub struct XudpDecoder {
    buf: Vec<u8>,
}

impl XudpDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 2 {
                break;
            }
            let meta_len =
                u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
            if meta_len < 4 {
                return Err(format!("XUDP meta 长度无效：{meta_len}"));
            }
            if self.buf.len() < 2 + meta_len {
                break;
            }
            let option = self.buf[2 + 3];
            if option & 0x01 == 0 {
                self.buf.drain(..2 + meta_len);
                continue;
            }
            if self.buf.len() < 2 + meta_len + 2 {
                break;
            }
            let data_len = u16::from_be_bytes([
                self.buf[2 + meta_len],
                self.buf[2 + meta_len + 1],
            ]) as usize;
            if self.buf.len() < 2 + meta_len + 2 + data_len {
                break;
            }
            let payload = self.buf
                [2 + meta_len + 2..2 + meta_len + 2 + data_len]
                .to_vec();
            self.buf.drain(..2 + meta_len + 2 + data_len);
            out.push(payload);
        }
        Ok(out)
    }
}

/// VLESS+REALITY UDP 会话任务（Manager 分派，事件模型同
/// Snell UDP）：无 flow 时 cmd=2 请求头 + 2 字节长度前缀
/// 数据报；Vision flow 时 Xray 拒绝 cmd=2，改走 XUDP
/// （v1.mux.cool + Vision padding + mux 帧，见
/// xudp_encode_frame）；plain vision 拦截 UDP/443
/// （见 check_udp_flow）。rx 关闭（cancel）即结束；
/// 对端关闭/协议错误经 Event::Error 上报，Swift 侧据此
/// 移除会话（Closed 事件不处理 UDP，见 RustQUICBridge）。
pub async fn run_udp(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    let result = async {
        let uuid = parse_uuid(&cfg.uuid)
            .ok_or_else(|| "vless 节点缺少有效 uuid".to_string())?;
        let flow = check_udp_flow(&cfg.flow, target_port)?;
        let params = reality_params(&cfg)?;
        let tcp = crate::chain::dial_tcp(&cfg, &cfg.host, cfg.port).await?;
        let mut stream = reality_handshake(tcp, &params).await?;
        // Vision flow：Xray 拒绝 cmd=2 UDP，改走 XUDP
        // （TCP 请求 v1.mux.cool:9527 + Vision padding +
        // mux 帧，互通实测）。无 flow 保持 cmd=2 长度前缀。
        let xudp = flow == "xtls-rprx-vision";
        let header = if xudp {
            vless_header(&uuid, flow, 1, "v1.mux.cool", 9527)?
        } else {
            vless_header(&uuid, flow, 2, &target_host, target_port)?
        };
        stream.write_all(&header).await?;
        sink(conn_id, Event::Connected);

        let mut decoder = VlessUdpDecoder::new();
        let mut vision_encoder = VisionEncoder::new(uuid);
        let mut vision_decoder = VisionDecoder::new(uuid);
        let mut xudp_decoder = XudpDecoder::new();
        let mut xudp_first = true;
        let mut xudp_global_id = [0u8; 8];
        xudp_global_id.copy_from_slice(&crate::random_bytes(8));
        let mut response_buf: Vec<u8> = Vec::new();
        let mut response_stripped = !xudp;
        loop {
            tokio::select! {
                payload = rx.recv() => {
                    match payload {
                        Some(data) => {
                            if xudp {
                                let frame = xudp_encode_frame(
                                    xudp_first,
                                    &target_host,
                                    target_port,
                                    &xudp_global_id,
                                    &data,
                                )?;
                                xudp_first = false;
                                let wire = vision_encoder.encode(&frame);
                                stream.write_all(&wire).await?;
                            } else {
                                let frame = encode_udp_datagram(&data)?;
                                stream.write_all(&frame).await?;
                            }
                        }
                        None => {
                            stream.cancel();
                            return Ok(());
                        }
                    }
                }
                chunk = stream.read_chunk() => {
                    match chunk? {
                        None => {
                            decoder.finish()?;
                            return Err(
                                "vless REALITY UDP 流被服务端关闭"
                                    .to_string(),
                            );
                        }
                        Some(data) => {
                            if xudp {
                                let mut payload = data;
                                if !response_stripped {
                                    response_buf
                                        .extend_from_slice(&payload);
                                    if response_buf.len() < 2 {
                                        continue;
                                    }
                                    let addon_len =
                                        response_buf[1] as usize;
                                    if response_buf.len()
                                        < 2 + addon_len
                                    {
                                        continue;
                                    }
                                    if response_buf[0] != 0 {
                                        return Err(format!(
                                            "VLESS 响应 version 不符：{}",
                                            response_buf[0]
                                        ));
                                    }
                                    payload = response_buf
                                        .split_off(2 + addon_len);
                                    response_buf.clear();
                                    response_stripped = true;
                                    if payload.is_empty() {
                                        continue;
                                    }
                                }
                                let plain = vision_decoder
                                    .feed(&payload)
                                    .map_err(|e| e.to_string())?;
                                for frame in
                                    xudp_decoder.feed(&plain)?
                                {
                                    sink(conn_id, Event::UdpData(bytes::Bytes::from(frame)));
                                }
                            } else {
                                for frame in decoder.feed(&data)? {
                                    sink(conn_id, Event::UdpData(bytes::Bytes::from(frame)));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn hrr_parse_and_ch2_rebuild() {
        // 构造 HelloRetryRequest：HRR random + session 回显 +
        // supported_versions + key_share(组) + cookie。
        let session = [7u8; 32];
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&HRR_RANDOM);
        body.push(32);
        body.extend_from_slice(&session);
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(0);
        let mut exts = Vec::new();
        exts.extend_from_slice(&43u16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&[0x03, 0x04]);
        exts.extend_from_slice(&51u16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&0x0017u16.to_be_bytes()); // secp256r1
        let cookie = b"retry-cookie";
        exts.extend_from_slice(&44u16.to_be_bytes());
        exts.extend_from_slice(
            &((cookie.len() + 2) as u16).to_be_bytes(),
        );
        exts.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
        exts.extend_from_slice(cookie);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut message = vec![2u8];
        message.extend_from_slice(
            &(body.len() as u32).to_be_bytes()[1..],
        );
        message.extend_from_slice(&body);
        let parsed = parse_server_hello(&message, &session).unwrap();
        assert!(parsed.is_hrr);
        assert_eq!(parsed.group, 0x0017);
        assert_eq!(parsed.cookie.as_deref(), Some(&cookie[..]));

        // CH2：被选组单 key_share + cookie 回显 + session 重密封。
        let params = RealityParams {
            server_name: "example.com".into(),
            public_key: [9u8; 32],
            short_id: [1, 2, 3, 4, 0, 0, 0, 0],
            fingerprint: "chrome".into(),
            spider_x: "/".into(),
            alpn: vec![b"h2".to_vec()],
            mldsa65_verify: None,
        };
        let mut built = build_client_hello(&params).unwrap();
        let (ch2, _session) = build_hello_message(
            &mut built,
            &params.hello_params(),
            &[0x0017],
            parsed.cookie.as_deref(),
        )
        .unwrap();
        assert!(ch2
            .windows(cookie.len())
            .any(|w| w == cookie));
        assert!(built.ec_private.is_some());
        // fp 画像差异：chrome 与 firefox 密码套件/扩展不同。
        let chrome = fp_profile("chrome");
        let firefox = fp_profile("firefox");
        assert_ne!(chrome.cipher_suites, firefox.cipher_suites);
        assert!(chrome.grease);
        assert!(!firefox.grease);
    }

    #[test]
    fn vless_udp_header_and_datagram_codec() {
        let uuid = [0x11u8; 16];
        // cmd=2、端口在地址前、域名 ATYP=2。
        let header =
            vless_header(&uuid, "", 2, "example.com", 53).unwrap();
        let mut expected = vec![0u8];
        expected.extend_from_slice(&uuid);
        expected.extend_from_slice(&[0, 2, 0, 53, 2, 11]);
        expected.extend_from_slice(b"example.com");
        assert_eq!(header, expected);
        // Vision addon 带 flow，cmd 仍为 2。
        let vision = vless_header(
            &uuid,
            "xtls-rprx-vision",
            2,
            "1.2.3.4",
            443,
        )
        .unwrap();
        assert_eq!(vision[17], 18); // addonLen
        assert_eq!(&vision[18..20], &[0x0A, 0x10]);
        assert_eq!(&vision[20..36], b"xtls-rprx-vision");
        assert_eq!(vision[36], 2);
        assert_eq!(&vision[37..39], &[0x01, 0xBB]);
        assert_eq!(vision[39], 1);
        assert_eq!(&vision[40..44], &[1, 2, 3, 4]);
        // 域名过长明确报错，不截断长度字节。
        assert!(vless_header(&uuid, "", 2, &"a".repeat(256), 53)
            .is_err());

        // 数据报帧与增量解码（响应头 + 分片/粘包 + 零长帧）。
        assert_eq!(
            encode_udp_datagram(b"hi").unwrap(),
            vec![0, 2, b'h', b'i']
        );
        assert!(encode_udp_datagram(&vec![0u8; 65536]).is_err());
        let mut decoder = VlessUdpDecoder::new();
        // 响应头 version=0 addonLen=0，随后两帧粘包。
        let mut wire = vec![0u8, 0];
        wire.extend_from_slice(&encode_udp_datagram(b"one").unwrap());
        wire.extend_from_slice(&encode_udp_datagram(b"").unwrap());
        wire.extend_from_slice(&encode_udp_datagram(b"three").unwrap());
        let mut frames = Vec::new();
        for byte in &wire {
            frames.extend(decoder.feed(&[*byte]).unwrap());
        }
        assert_eq!(
            frames,
            vec![b"one".to_vec(), Vec::new(), b"three".to_vec()]
        );
        decoder.finish().unwrap();
        // 半截帧 finish 报错；响应 version 不符报错。
        let mut truncated = VlessUdpDecoder::new();
        truncated.feed(&[0, 0, 0, 5, b'x']).unwrap();
        assert!(truncated.finish().is_err());
        let mut bad_version = VlessUdpDecoder::new();
        assert!(bad_version.feed(&[1, 0]).is_err());
    }

    #[test]
    fn vless_udp_flow_policy() {
        assert_eq!(check_udp_flow("", 443).unwrap(), "");
        assert_eq!(
            check_udp_flow("xtls-rprx-vision", 53).unwrap(),
            "xtls-rprx-vision"
        );
        // plain vision 拦截 UDP/443，-udp443 变体放行且
        // 线格式 flow 规范化。
        assert!(check_udp_flow("xtls-rprx-vision", 443).is_err());
        assert_eq!(
            check_udp_flow("xtls-rprx-vision-udp443", 443).unwrap(),
            "xtls-rprx-vision"
        );
        assert!(check_udp_flow("xtls-rprx-direct", 53).is_err());
    }

    #[test]
    fn xudp_frame_roundtrip() {
        let gid = [1u8; 8];
        let first =
            xudp_encode_frame(true, "127.0.0.1", 53, &gid, b"hello")
                .unwrap();
        // meta: ID0 status1 opt1 net2 port53 type1 addr4 gid8 = 20
        assert_eq!(&first[..2], &20u16.to_be_bytes());
        assert_eq!(first[4], 0x01);
        let keep =
            xudp_encode_frame(false, "example.com", 443, &gid, b"world!")
                .unwrap();
        assert_eq!(keep[4], 0x02);
        let mut decoder = XudpDecoder::new();
        let mut frames = decoder.feed(&first[..5]).unwrap();
        assert!(frames.is_empty());
        frames.extend(decoder.feed(&first[5..]).unwrap());
        frames.extend(decoder.feed(&keep).unwrap());
        assert_eq!(frames, vec![b"hello".to_vec(), b"world!".to_vec()]);
    }

    #[test]
    fn hkdf_expand_label_rfc8448() {
        // RFC 8448 §3：early_secret 与 derived 等向量（SHA256）。
        let cipher = Cipher::Aes128Sha256;
        let zeros = [0u8; 32];
        let early = cipher.hkdf_extract(&zeros, &zeros);
        assert_eq!(
            hex(&early),
            "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
        );
        let derived = cipher.derive_secret(
            &early,
            "derived",
            &cipher.empty_hash(),
        );
        assert_eq!(
            hex(&derived),
            "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
        );
    }

    #[test]
    fn client_hello_session_sealed_and_openable() {
        // 服务端视角：用静态私钥开 session_id 应得 sid/时间戳。
        let server_private = [9u8; 32];
        let server_secret = StaticSecret::from(server_private);
        let server_public = PublicKey::from(&server_secret);
        let params = RealityParams {
            server_name: "www.example.com".into(),
            public_key: *server_public.as_bytes(),
            short_id: parse_short_id("0123456789abcdef").unwrap(),
            fingerprint: "chrome".into(),
            spider_x: "/".into(),
            alpn: vec![],
            mldsa65_verify: None,
        };
        let built = build_client_hello(&params).unwrap();
        // AAD 为 session 置零的 ClientHello。
        let mut zeroed = built.message.clone();
        zeroed[39..71].copy_from_slice(&[0u8; 32]);
        // 服务端 ECDH：静态私钥 × 客户端经典份额公钥。
        // 从 ClientHello key_share 提取经典份额较繁，改用
        // auth_key 直接开（客户端派生与服务端派生同值由
        // reality.rs 原语测试覆盖）。
        let plain = crate::reality::open_session_id(
            &built.auth_key,
            &built.random,
            &built.session_id,
            &zeroed,
        )
        .unwrap();
        assert_eq!(&plain[8..16], &params.short_id);
        assert!(built.message.len() >= 512);
        // 双份额存在：混合份额长度 1216。
        assert!(built
            .message
            .windows(2)
            .any(|w| w == GROUP_X25519MLKEM768.to_be_bytes()));
    }
    // MARK: 回环假 REALITY 服务端（按公开线格式脚本化）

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
    fn build_ed25519_cert(public_key: &[u8; 32], signature: &[u8]) -> Vec<u8> {
        let alg = der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70]));
        let name = der_tlv(
            0x30,
            &der_tlv(
                0x31,
                &der_tlv(
                    0x30,
                    &[
                        der_tlv(0x06, &[0x55, 0x04, 0x03]),
                        der_tlv(0x0c, b"www.example.com"),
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
        let mut sig_bits = vec![0u8];
        sig_bits.extend_from_slice(signature);
        der_tlv(
            0x30,
            &[tbs, alg, der_tlv(0x03, &sig_bits)].concat(),
        )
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

    /// 假服务端：完成 REALITY 握手后回显应用数据（VLESS 响应头
    /// 由调用方预期时先发）。返回服务端观察到的首块应用数据。
    async fn fake_reality_server(
        listener: tokio::net::TcpListener,
        server_private: [u8; 32],
        expected_sid: [u8; 8],
        group: u16,
        cipher_id: u16,
        bad_hmac: bool,
    ) -> Result<Vec<u8>, String> {
        let (mut tcp, _) = listener
            .accept()
            .await
            .map_err(|e| e.to_string())?;
        let mut reader = RecordReader::new();
        let (_, ch_record) = reader
            .read_record(&mut tcp)
            .await?
            .ok_or("no ClientHello")?;
        let ch = ch_record;
        // 解析 ClientHello：random/session/key_shares。
        let body = &ch[4..];
        let random: [u8; 32] = body[2..34].try_into().unwrap();
        let session_len = body[34] as usize;
        assert_eq!(session_len, 32);
        let session_id: [u8; 32] =
            body[35..67].try_into().unwrap();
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
        let mut shares: Vec<(u16, Vec<u8>)> = Vec::new();
        while pos + 4 <= ext_end {
            let id =
                u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap());
            let len = u16::from_be_bytes(
                body[pos + 2..pos + 4].try_into().unwrap(),
            ) as usize;
            pos += 4;
            if id == 51 {
                let data = &body[pos..pos + len];
                let list_len =
                    u16::from_be_bytes(data[0..2].try_into().unwrap())
                        as usize;
                let mut p = 2usize;
                while p + 4 <= 2 + list_len {
                    let g = u16::from_be_bytes(
                        data[p..p + 2].try_into().unwrap(),
                    );
                    let l = u16::from_be_bytes(
                        data[p + 2..p + 4].try_into().unwrap(),
                    ) as usize;
                    shares.push((g, data[p + 4..p + 4 + l].to_vec()));
                    p += 4 + l;
                }
            }
            pos += len;
        }
        let classic_pub = shares
            .iter()
            .find(|(g, _)| *g == GROUP_X25519)
            .map(|(_, v)| v.clone())
            .ok_or("no x25519 share")?;
        // authKey 与 session_id 开启校验。
        let static_secret = StaticSecret::from(server_private);
        let mut classic_pub_arr = [0u8; 32];
        classic_pub_arr.copy_from_slice(&classic_pub);
        let shared_auth = static_secret
            .diffie_hellman(&PublicKey::from(classic_pub_arr));
        let auth_key =
            crate::reality::derive_auth_key(shared_auth.as_bytes(), &random);
        let mut zeroed = ch.clone();
        zeroed[39..71].copy_from_slice(&[0u8; 32]);
        let plain = crate::reality::open_session_id(
            &auth_key,
            &random,
            &session_id,
            &zeroed,
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(&plain[8..16], &expected_sid);

        // 服务端临时份额与共享秘密。
        let eph_private_vec = crate::random_bytes(32);
        let mut eph_private = [0u8; 32];
        eph_private.copy_from_slice(&eph_private_vec);
        let eph_secret = StaticSecret::from(eph_private);
        let eph_public = PublicKey::from(&eph_secret);
        let (server_share, shared) = if group == GROUP_X25519MLKEM768 {
            let hybrid = shares
                .iter()
                .find(|(g, _)| *g == GROUP_X25519MLKEM768)
                .map(|(_, v)| v.clone())
                .ok_or("no hybrid share")?;
            assert_eq!(hybrid.len(), 1184 + 32);
            use ::kem::Encapsulate;
            let ek_encoded = ml_kem::Encoded::<<ml_kem::MlKem768 as ml_kem::KemCore>::EncapsulationKey>::try_from(
                &hybrid[..1184],
            )
            .map_err(|_| "ek len".to_string())?;
            let ek = <ml_kem::MlKem768 as ml_kem::KemCore>::EncapsulationKey::from_bytes(
                &ek_encoded,
            );
            let mut rng = rand_core::OsRng;
            let (ct, mlkem_ss) = ek
                .encapsulate(&mut rng)
                .map_err(|_| "encap".to_string())?;
            let mut client_x_pub = [0u8; 32];
            client_x_pub.copy_from_slice(&hybrid[1184..]);
            let x_ss = eph_secret
                .diffie_hellman(&PublicKey::from(client_x_pub));
            let mut share = ct.to_vec();
            share.extend_from_slice(eph_public.as_bytes());
            let mut shared = mlkem_ss.to_vec();
            shared.extend_from_slice(x_ss.as_bytes());
            (share, shared)
        } else {
            let x_ss = eph_secret
                .diffie_hellman(&PublicKey::from(classic_pub_arr));
            (eph_public.as_bytes().to_vec(), x_ss.as_bytes().to_vec())
        };

        // ServerHello。
        let cipher = Cipher::from_id(cipher_id).unwrap();
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&[0x03, 0x03]);
        sh_body.extend_from_slice(&crate::random_bytes(32));
        sh_body.push(32);
        sh_body.extend_from_slice(&session_id);
        sh_body.extend_from_slice(&cipher_id.to_be_bytes());
        sh_body.push(0);
        let mut sh_ext = Vec::new();
        sh_ext.extend_from_slice(&ext(43, &[0x03, 0x04]));
        let mut ks = Vec::new();
        ks.extend_from_slice(&group.to_be_bytes());
        ks.extend_from_slice(&vec16(&server_share));
        sh_ext.extend_from_slice(&ext(51, &ks));
        sh_body.extend_from_slice(&vec16(&sh_ext));
        let sh_msg = handshake_msg(2, &sh_body);
        let mut record = vec![22u8, 0x03, 0x03];
        record.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
        record.extend_from_slice(&sh_msg);
        tcp.write_all(&record).await.map_err(|e| e.to_string())?;

        // 密钥调度。
        let hash_len = cipher.hash_len();
        let zeros = vec![0u8; hash_len];
        let early = cipher.hkdf_extract(&zeros, &zeros);
        let derived =
            cipher.derive_secret(&early, "derived", &cipher.empty_hash());
        let handshake_secret = cipher.hkdf_extract(&derived, &shared);
        let mut transcript = ch.clone();
        transcript.extend_from_slice(&sh_msg);
        let th = cipher.hash(&transcript);
        let client_hs = cipher.derive_secret(
            &handshake_secret,
            "c hs traffic",
            &th,
        );
        let server_hs = cipher.derive_secret(
            &handshake_secret,
            "s hs traffic",
            &th,
        );
        let mut server_hs_state =
            RecordState::new(cipher, server_hs.clone());
        let mut client_hs_state = RecordState::new(cipher, client_hs.clone());

        // EE（ALPN h2）+ Certificate + CertificateVerify + Finished。
        let ee_body = {
            let mut alpn_list = vec![2u8];
            alpn_list.extend_from_slice(b"h2");
            let alpn_ext = ext(16, &vec16(&alpn_list));
            vec16(&alpn_ext)
        };
        let ee_msg = handshake_msg(8, &ee_body);
        transcript.extend_from_slice(&ee_msg);

        let signing_key =
            ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let cert_pub = signing_key.verifying_key().to_bytes();
        let signature = if bad_hmac {
            vec![0u8; 64]
        } else {
            crate::reality::cert_hmac(&auth_key, &cert_pub)
        };
        let cert_der = build_ed25519_cert(&cert_pub, &signature);
        let mut cert_body = vec![0u8]; // context
        let mut entry = Vec::new();
        entry.extend_from_slice(&[
            (cert_der.len() >> 16) as u8,
            (cert_der.len() >> 8) as u8,
            cert_der.len() as u8,
        ]);
        entry.extend_from_slice(&cert_der);
        entry.extend_from_slice(&[0, 0]); // extensions
        cert_body.extend_from_slice(&[
            (entry.len() >> 16) as u8,
            (entry.len() >> 8) as u8,
            entry.len() as u8,
        ]);
        cert_body.extend_from_slice(&entry);
        let cert_msg = handshake_msg(11, &cert_body);
        transcript.extend_from_slice(&cert_msg);

        let mut signed = vec![0x20u8; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        signed.push(0);
        signed.extend_from_slice(&cipher.hash(&transcript));
        use ed25519_dalek::Signer;
        let cv_sig = signing_key.sign(&signed);
        let mut cv_body = Vec::new();
        cv_body.extend_from_slice(&0x0807u16.to_be_bytes());
        cv_body.extend_from_slice(&vec16(&cv_sig.to_bytes()));
        let cv_msg = handshake_msg(15, &cv_body);
        transcript.extend_from_slice(&cv_msg);

        let verify = cipher
            .finished_verify_data(&server_hs, &cipher.hash(&transcript));
        let finished_msg = handshake_msg(20, &verify);
        transcript.extend_from_slice(&finished_msg);

        let flight = [ee_msg, cert_msg, cv_msg, finished_msg].concat();
        let flight_record =
            server_hs_state.encrypt_record(22, &flight)?;
        tcp.write_all(&flight_record)
            .await
            .map_err(|e| e.to_string())?;

        if bad_hmac {
            // 客户端应 spider 后断开；读到 EOF/超时即返回。
            let mut buf = [0u8; 4096];
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                tcp.read(&mut buf),
            )
            .await;
            return Ok(Vec::new());
        }

        // 客户端 Finished。
        let (header, payload) = reader
            .read_record(&mut tcp)
            .await?
            .ok_or("no client Finished")?;
        let (ct, content) =
            client_hs_state.decrypt_record(&header, &payload)?;
        assert_eq!(ct, 22);
        assert_eq!(content[0], 20);
        let expected_client_verify = cipher.finished_verify_data(
            &client_hs,
            &cipher.hash(&transcript),
        );
        assert_eq!(&content[4..], expected_client_verify.as_slice());

        // 应用密钥与回显。
        let derived2 = cipher.derive_secret(
            &handshake_secret,
            "derived",
            &cipher.empty_hash(),
        );
        let master = cipher.hkdf_extract(&derived2, &zeros);
        let th2 = cipher.hash(&transcript);
        let client_app =
            cipher.derive_secret(&master, "c ap traffic", &th2);
        let server_app =
            cipher.derive_secret(&master, "s ap traffic", &th2);
        let mut client_app_state = RecordState::new(cipher, client_app);
        let mut server_app_state = RecordState::new(cipher, server_app);

        let (header, payload) = reader
            .read_record(&mut tcp)
            .await?
            .ok_or("no app data")?;
        let (ct, content) =
            client_app_state.decrypt_record(&header, &payload)?;
        assert_eq!(ct, 23);
        // 回显：VLESS 响应头 + 原样内容（调用方断言）。
        let mut echo = vec![0u8, 0];
        echo.extend_from_slice(&content);
        let record = server_app_state.encrypt_record(23, &echo)?;
        tcp.write_all(&record).await.map_err(|e| e.to_string())?;
        // 等客户端关闭。
        let mut buf = [0u8; 4096];
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            tcp.read(&mut buf),
        )
        .await;
        Ok(content)
    }

    async fn run_loopback(group: u16, cipher_id: u16, bad_hmac: bool) {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_private = [9u8; 32];
        let server_public =
            PublicKey::from(&StaticSecret::from(server_private));
        let sid = parse_short_id("0123456789abcdef").unwrap();
        let server = tokio::spawn(fake_reality_server(
            listener,
            server_private,
            sid,
            group,
            cipher_id,
            bad_hmac,
        ));
        let params = RealityParams {
            server_name: "www.example.com".into(),
            public_key: *server_public.as_bytes(),
            short_id: sid,
            fingerprint: "chrome".into(),
            spider_x: "/spider".into(),
            alpn: vec![],
            mldsa65_verify: None,
        };
        let tcp = TcpStream::connect(addr).await.unwrap();
        let handshake = reality_handshake(tcp, &params).await;
        if bad_hmac {
            let err = handshake.err().expect("bad hmac must fail");
            assert!(err.contains("认证失败"), "{err}");
            server.await.unwrap().unwrap();
            return;
        }
        let mut stream = handshake.unwrap();
        assert_eq!(stream.negotiated_alpn(), Some(&b"h2"[..]));
        stream.write_all(b"hello-reality").await.unwrap();
        let echoed = stream.read_chunk().await.unwrap().unwrap();
        assert_eq!(echoed, b"\x00\x00hello-reality");
        stream.close_write().await;
        let observed = server.await.unwrap().unwrap();
        assert_eq!(observed, b"hello-reality");
    }

    #[tokio::test]
    async fn loopback_hybrid_aes128() {
        run_loopback(GROUP_X25519MLKEM768, 0x1301, false).await;
    }

    #[tokio::test]
    async fn loopback_x25519_aes256() {
        run_loopback(GROUP_X25519, 0x1302, false).await;
    }

    #[tokio::test]
    async fn loopback_hybrid_chacha() {
        run_loopback(GROUP_X25519MLKEM768, 0x1303, false).await;
    }

    #[tokio::test]
    async fn loopback_bad_hmac_spider_and_fail() {
        run_loopback(GROUP_X25519, 0x1301, true).await;
    }

}
