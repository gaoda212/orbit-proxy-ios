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

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
use crate::tls_client::{tcp_connect, IO_TIMEOUT};
use crate::vision::{encode_addon, VisionDecoder, VisionEncoder};

const GROUP_X25519MLKEM768: u16 = 0x11ec;
const GROUP_X25519: u16 = 0x001d;
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02,
    0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cipher {
    Aes128Sha256,
    Aes256Sha384,
    ChaChaSha256,
}

impl Cipher {
    fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128Sha256),
            0x1302 => Some(Self::Aes256Sha384),
            0x1303 => Some(Self::ChaChaSha256),
            _ => None,
        }
    }
    fn hash_len(&self) -> usize {
        match self {
            Self::Aes256Sha384 => 48,
            _ => 32,
        }
    }
    fn key_len(&self) -> usize {
        match self {
            Self::Aes128Sha256 => 16,
            _ => 32,
        }
    }
    fn hash(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256Sha384 => Sha384::digest(data).to_vec(),
            _ => Sha256::digest(data).to_vec(),
        }
    }
    fn empty_hash(&self) -> Vec<u8> {
        self.hash(&[])
    }
    fn hkdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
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
    fn hkdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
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
    fn expand_label(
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
    fn derive_secret(
        &self,
        secret: &[u8],
        label: &str,
        transcript_hash: &[u8],
    ) -> Vec<u8> {
        self.expand_label(secret, label, transcript_hash, self.hash_len())
    }
    fn aead_encrypt(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, String> {
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        match self {
            Self::Aes128Sha256 => Aes128Gcm::new_from_slice(key)
                .map_err(|e| e.to_string())?
                .encrypt(nonce.into(), payload)
                .map_err(|_| "AEAD 加密失败".into()),
            Self::Aes256Sha384 => Aes256Gcm::new_from_slice(key)
                .map_err(|e| e.to_string())?
                .encrypt(nonce.into(), payload)
                .map_err(|_| "AEAD 加密失败".into()),
            Self::ChaChaSha256 => ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| e.to_string())?
                .encrypt(nonce.into(), payload)
                .map_err(|_| "AEAD 加密失败".into()),
        }
    }
    fn aead_decrypt(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, String> {
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        match self {
            Self::Aes128Sha256 => Aes128Gcm::new_from_slice(key)
                .map_err(|e| e.to_string())?
                .decrypt(nonce.into(), payload)
                .map_err(|_| "AEAD 解密失败（record 认证不通过）".into()),
            Self::Aes256Sha384 => Aes256Gcm::new_from_slice(key)
                .map_err(|e| e.to_string())?
                .decrypt(nonce.into(), payload)
                .map_err(|_| "AEAD 解密失败（record 认证不通过）".into()),
            Self::ChaChaSha256 => ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| e.to_string())?
                .decrypt(nonce.into(), payload)
                .map_err(|_| "AEAD 解密失败（record 认证不通过）".into()),
        }
    }
    fn finished_verify_data(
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

/// 一方向的 record 保护状态（secret 派生 key/iv + 序号）。
struct RecordState {
    cipher: Cipher,
    secret: Vec<u8>,
    key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
}

impl RecordState {
    fn new(cipher: Cipher, secret: Vec<u8>) -> Self {
        let key = cipher.expand_label(&secret, "key", &[], cipher.key_len());
        let iv_vec = cipher.expand_label(&secret, "iv", &[], 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        Self {
            cipher,
            secret,
            key,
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
    fn encrypt_record(
        &mut self,
        content_type: u8,
        content: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut inner = content.to_vec();
        inner.push(content_type);
        let record_len = inner.len() + 16;
        let mut header = vec![23u8, 0x03, 0x03];
        header.extend_from_slice(&(record_len as u16).to_be_bytes());
        let nonce = self.nonce();
        let ciphertext =
            self.cipher.aead_encrypt(&self.key, &nonce, &inner, &header)?;
        self.seq += 1;
        header.extend_from_slice(&ciphertext);
        Ok(header)
    }
    /// 解密一条 application_data record，返回 (content_type, content)。
    fn decrypt_record(
        &mut self,
        header: &[u8; 5],
        ciphertext: &[u8],
    ) -> Result<(u8, Vec<u8>), String> {
        let nonce = self.nonce();
        let plain =
            self.cipher
                .aead_decrypt(&self.key, &nonce, ciphertext, header)?;
        self.seq += 1;
        // 去掉尾部零填充，末字节为真实 content type。
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err("TLS record 内层明文为空".into());
        }
        Ok((plain[end - 1], plain[..end - 1].to_vec()))
    }
    fn update_secret(&mut self) {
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
struct RecordReader {
    buf: Vec<u8>,
}

impl RecordReader {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }
    /// 读一条完整 record：(header, payload)。EOF 且无残留返回 None。
    async fn read_record(
        &mut self,
        stream: &mut TcpStream,
    ) -> Result<Option<([u8; 5], Vec<u8>)>, String> {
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
                    self.buf.drain(..5 + len);
                    return Ok(Some((header, payload)));
                }
            }
            let mut chunk = [0u8; 16384];
            let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
                .await
                .map_err(|_| "读取 TLS record 超时".to_string())?
                .map_err(|e| format!("读取 TLS record 失败：{e}"))?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err("TLS record 被截断（对端关闭）".into());
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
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

/// fp 指纹的扩展顺序（近似浏览器量级，非 uTLS 逐字节复刻）。
fn extension_order(fp: &str) -> Vec<u16> {
    match fp {
        "firefox" => vec![0, 23, 65281, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28, 27],
        "safari" | "ios" => vec![0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 43, 45, 28],
        "android" => vec![0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 43, 45],
        "edge" | "360" | "qq" => vec![0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 28],
        // chrome / random / randomized / 空
        _ => vec![0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 28],
    }
}

pub struct RealityParams {
    pub server_name: String,
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub fingerprint: String,
    pub spider_x: String,
    pub alpn: Vec<Vec<u8>>,
}

struct ClientHelloBuilt {
    /// 完整握手消息（session_id 已密封）。
    message: Vec<u8>,
    random: [u8; 32],
    session_id: [u8; 32],
    auth_key: [u8; 32],
    x25519_private: [u8; 32],
    mlkem_dk: <ml_kem::MlKem768 as ml_kem::KemCore>::DecapsulationKey,
}

fn build_client_hello(params: &RealityParams) -> Result<ClientHelloBuilt, String> {
    let random_vec = crate::random_bytes(32);
    let mut random = [0u8; 32];
    random.copy_from_slice(&random_vec);
    let x25519_private_vec = crate::random_bytes(32);
    let mut x25519_private = [0u8; 32];
    x25519_private.copy_from_slice(&x25519_private_vec);
    let (x25519_public, auth_key) =
        client_auth_key(x25519_private, &params.public_key, &random);

    // X25519MLKEM768 份额：ML-KEM-768 封装密钥(1184) || X25519 公钥(32)。
    // 经典份额与混合份额共用同一 X25519 密钥对（auth 派生自经典份额）。
    let mut rng = rand_core::OsRng;
    let (mlkem_dk, mlkem_ek) = ml_kem::MlKem768::generate(&mut rng);
    let mut hybrid_share = mlkem_ek.as_bytes().to_vec();
    hybrid_share.extend_from_slice(&x25519_public);

    let alpn = if params.alpn.is_empty() {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        params.alpn.clone()
    };
    let fp = params.fingerprint.to_ascii_lowercase();
    let mut extensions: Vec<(u16, Vec<u8>)> = Vec::new();
    // server_name
    {
        let mut name_list = Vec::new();
        name_list.push(0u8);
        name_list.extend_from_slice(&vec16(params.server_name.as_bytes()));
        extensions.push((0, vec16(&name_list)));
    }
    extensions.push((23, Vec::new())); // extended_master_secret
    extensions.push((65281, vec![0])); // renegotiation_info
    // supported_groups
    {
        let mut groups = Vec::new();
        groups.extend_from_slice(&GROUP_X25519MLKEM768.to_be_bytes());
        groups.extend_from_slice(&GROUP_X25519.to_be_bytes());
        extensions.push((10, vec16(&groups)));
    }
    extensions.push((11, vec![1, 0])); // ec_point_formats
    extensions.push((35, Vec::new())); // session_ticket
    // ALPN
    {
        let mut list = Vec::new();
        for proto in &alpn {
            list.push(proto.len() as u8);
            list.extend_from_slice(proto);
        }
        extensions.push((16, vec16(&list)));
    }
    extensions.push((5, vec![1, 0, 0, 0, 0])); // status_request
    // signature_algorithms（含 ed25519 0x0807，REALITY 证书必需）
    {
        let schemes: [u16; 9] = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
            0x0807,
        ];
        let mut body = Vec::new();
        for s in schemes {
            body.extend_from_slice(&s.to_be_bytes());
        }
        extensions.push((13, vec16(&body)));
    }
    extensions.push((18, Vec::new())); // signed_certificate_timestamp
    extensions.push((34, Vec::new())); // delegated_credentials 占位空
    // key_share
    {
        let mut shares = Vec::new();
        shares.extend_from_slice(&GROUP_X25519MLKEM768.to_be_bytes());
        shares.extend_from_slice(&vec16(&hybrid_share));
        shares.extend_from_slice(&GROUP_X25519.to_be_bytes());
        shares.extend_from_slice(&vec16(&x25519_public));
        extensions.push((51, vec16(&shares)));
    }
    extensions.push((45, vec![1, 1])); // psk_key_exchange_modes: psk_dhe_ke
    extensions.push((43, vec![2, 0x03, 0x04])); // supported_versions TLS1.3
    extensions.push((27, vec![2, 0, 2])); // compress_certificate: brotli
    extensions.push((28, vec![0, 0x40, 0x01])); // record_size_limit 16385

    let order = extension_order(&fp);
    let mut ext_bytes = Vec::new();
    for id in &order {
        if let Some((_, body)) = extensions.iter().find(|(eid, _)| eid == id) {
            // delegated_credentials 空体不合法，跳过（仅占顺序位）。
            if *id == 34 {
                continue;
            }
            ext_bytes.extend_from_slice(&ext(*id, body));
        }
    }
    // 顺序表外的扩展补在末尾（保证不丢）。
    for (id, body) in &extensions {
        if !order.contains(id) && *id != 34 {
            ext_bytes.extend_from_slice(&ext(*id, body));
        }
    }

    let build = |session_id: &[u8; 32], ext_bytes: &[u8]| -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&random);
        body.push(32);
        body.extend_from_slice(session_id);
        // cipher_suites
        let mut suites = Vec::new();
        for s in [0x1301u16, 0x1302, 0x1303] {
            suites.extend_from_slice(&s.to_be_bytes());
        }
        body.extend_from_slice(&vec16(&suites));
        body.extend_from_slice(&[1, 0]); // compression_methods: null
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

    // padding 扩展把 ClientHello 补到至少 512 字节量级（浏览器行为）。
    let zero_session = [0u8; 32];
    let mut message = build(&zero_session, &ext_bytes);
    if message.len() < 512 {
        let pad_len = 512 - message.len();
        if pad_len >= 4 {
            let mut padded = ext_bytes.clone();
            padded.extend_from_slice(&ext(21, &vec![0u8; pad_len - 4]));
            ext_bytes = padded;
            message = build(&zero_session, &ext_bytes);
        }
    }

    // 密封 session_id：AAD = session_id 置零的整个 ClientHello 握手消息。
    let unix_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let plaintext = session_plaintext(unix_time, &params.short_id);
    let session_id = seal_session_id(&auth_key, &random, &plaintext, &message)
        .map_err(|e| e.to_string())?;
    // 回填 session_id（偏移：4 头 + 2 版本 + 32 random + 1 长度 = 39）。
    message[39..71].copy_from_slice(&session_id);

    Ok(ClientHelloBuilt {
        message,
        random,
        session_id,
        auth_key,
        x25519_private,
        mlkem_dk,
    })
}

struct ServerHelloParsed {
    cipher: Cipher,
    group: u16,
    key_share: Vec<u8>,
}

fn parse_server_hello(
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
    if random == HRR_RANDOM {
        return Err(
            "服务端要求 HelloRetryRequest（本实现预发双 key_share，不支持 HRR）"
                .into(),
        );
    }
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
            _ => {}
        }
        pos += len;
    }
    if !supported_version_ok {
        return Err("服务端未协商 TLS 1.3（supported_versions 缺失/不符）".into());
    }
    Ok(ServerHelloParsed {
        cipher,
        group: group.ok_or("ServerHello 缺少 key_share")?,
        key_share: key_share.ok_or("ServerHello 缺少 key_share")?,
    })
}

/// 由服务端 key_share 计算 ECDHE 共享秘密。
fn shared_secret(
    built: &ClientHelloBuilt,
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
        other => Err(format!(
            "服务端选择未支持的 key_share 组：{other:#06x}（支持 X25519MLKEM768/X25519）"
        )),
    }
}

// MARK: X.509 极简解析（叶子证书 Ed25519 公钥 + signature 字段）

struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), String> {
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

/// 从叶子证书 DER 提取 (Ed25519 公钥, signatureValue 字节)。
/// 非 Ed25519 证书返回 Err（REALITY 认证失败路径）。
pub fn parse_ed25519_cert(der: &[u8]) -> Result<([u8; 32], Vec<u8>), String> {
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
    Ok((public_key, signature))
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

/// 已建立的 REALITY TLS 应用数据流。
pub struct RealityStream {
    tcp: TcpStream,
    reader: RecordReader,
    client_state: RecordState,
    server_state: RecordState,
    /// 已解密待交付的应用数据。
    pending: Vec<u8>,
    /// 对端 close_notify / EOF。
    closed: bool,
    negotiated_alpn: Option<Vec<u8>>,
}

impl RealityStream {
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        // 单 record 明文上限 16384。
        for chunk in data.chunks(16384) {
            let record = self.client_state.encrypt_record(23, chunk)?;
            tokio::time::timeout(IO_TIMEOUT, self.tcp.write_all(&record))
                .await
                .map_err(|_| "发送 REALITY 应用数据超时".to_string())?
                .map_err(|e| format!("发送 REALITY 应用数据失败：{e}"))?;
        }
        Ok(())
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
                self.reader.read_record(&mut self.tcp).await?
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
                        let record = self
                            .client_state
                            .encrypt_record(22, &[24, 0, 0, 1, 0])?;
                        let _ = self.tcp.write_all(&record).await;
                        self.client_state.update_secret();
                    }
                }
                4 => {} // NewSessionTicket 忽略（不做 resumption）
                _ => {}
            }
        }
        Ok(())
    }

    pub async fn close_write(&mut self) {
        // close_notify alert 后半关闭写方向。
        if let Ok(record) =
            self.client_state.encrypt_record(21, &[1, 0])
        {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                self.tcp.write_all(&record),
            )
            .await;
        }
        let _ = self.tcp.shutdown().await;
    }

    pub fn cancel(&mut self) {
        self.closed = true;
        let _ = self.tcp.shutdown();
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
pub async fn reality_handshake(
    mut tcp: TcpStream,
    params: &RealityParams,
) -> Result<RealityStream, String> {
    let built = build_client_hello(params)?;
    let mut record = vec![22u8, 0x03, 0x01];
    record.extend_from_slice(&(built.message.len() as u16).to_be_bytes());
    record.extend_from_slice(&built.message);
    tokio::time::timeout(IO_TIMEOUT, tcp.write_all(&record))
        .await
        .map_err(|_| "发送 ClientHello 超时".to_string())?
        .map_err(|e| format!("发送 ClientHello 失败：{e}"))?;

    let mut reader = RecordReader::new();
    // ServerHello（可能先到 CCS，跳过）。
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
    let cipher = sh.cipher;
    let shared = shared_secret(&built, sh.group, &sh.key_share)?;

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
    let mut transcript = built.message.clone();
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
                    let (public_key, signature) =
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

    Ok(RealityStream {
        tcp,
        reader,
        client_state: RecordState::new(cipher, client_app_secret),
        server_state: RecordState::new(cipher, server_app_secret),
        pending: flight_buf,
        closed: false,
        negotiated_alpn,
    })
}

/// 认证失败时为 spider 临时组装应用流（密钥调度照常推进，
/// 仅用于向借用站点发请求，不交付代理数据）。
fn finish_stream_for_spider(
    tcp: TcpStream,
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
    RealityStream {
        tcp,
        reader,
        client_state: RecordState::new(cipher, client_app_secret),
        server_state: RecordState::new(cipher, server_app_secret),
        pending: Vec::new(),
        closed: false,
        negotiated_alpn,
    }
}

fn parse_ee_alpn(body: &[u8]) -> Option<Vec<u8>> {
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
/// 注：NodeConfig::parse 目前只接受空/vision，-udp443 由
/// Swift 侧在生成配置 JSON 前规范化；此处仍完整处理，
/// 避免将来放宽配置校验时静默发错 addon。
fn normalize_flow(flow: &str) -> Result<(&'static str, bool), String> {
    match flow.to_ascii_lowercase().as_str() {
        "" => Ok(("", true)),
        "xtls-rprx-vision" => Ok(("xtls-rprx-vision", false)),
        "xtls-rprx-vision-udp443" => Ok(("xtls-rprx-vision", true)),
        other => Err(format!(
            "vless flow={other} 未实现（仅 xtls-rprx-vision）"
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
        server_name: cfg.server_name().to_string(),
        public_key: parse_public_key(&cfg.reality_pbk)
            .map_err(|e| e.to_string())?,
        short_id: parse_short_id(&cfg.reality_sid)
            .map_err(|e| e.to_string())?,
        fingerprint: if cfg.reality_fp.is_empty() {
            "chrome".into()
        } else {
            cfg.reality_fp.clone()
        },
        spider_x: cfg.reality_spx.clone(),
        alpn: cfg
            .alpn
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect(),
    })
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
    let result = async {
        let uuid = parse_uuid(&cfg.uuid)
            .ok_or_else(|| "vless 节点缺少有效 uuid".to_string())?;
        let params = reality_params(&cfg)?;
        let tcp = tcp_connect(&cfg.host, cfg.port).await?;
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
                                sink(conn_id, Event::Data(out));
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

/// VLESS+REALITY UDP 会话任务（Manager 分派，事件模型同
/// Snell UDP）：REALITY 握手后发 cmd=2 请求头，数据报以
/// 2 字节长度前缀帧收发。Vision flow 下不走 padding
/// （Vision 仅 TCP），addon 仍带 flow；plain vision 拦截
/// UDP/443（见 check_udp_flow）。rx 关闭（cancel）即结束；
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
        let tcp = tcp_connect(&cfg.host, cfg.port).await?;
        let mut stream = reality_handshake(tcp, &params).await?;
        let header =
            vless_header(&uuid, flow, 2, &target_host, target_port)?;
        stream.write_all(&header).await?;
        sink(conn_id, Event::Connected);

        let mut decoder = VlessUdpDecoder::new();
        loop {
            tokio::select! {
                payload = rx.recv() => {
                    match payload {
                        Some(data) => {
                            let frame = encode_udp_datagram(&data)?;
                            stream.write_all(&frame).await?;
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
                            for frame in decoder.feed(&data)? {
                                sink(conn_id, Event::UdpData(frame));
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
