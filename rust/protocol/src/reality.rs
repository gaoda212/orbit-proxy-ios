//! VLESS REALITY 认证原语（公开规范互操作实现）与可行性结论。
//!
//! REALITY 线上机制（公开资料）：客户端发 TLS 1.3 ClientHello，
//! SNI 为借用站点域名；legacy session_id 32 字节中前 16 字节是
//! 明文结构 `[ver 3][0][unixTime 4 BE][shortId 8]`，用
//! AES-256-GCM 密封：密钥 = HKDF-SHA256(IKM=X25519(客户端临时
//! 私钥, 服务端静态公钥 pbk), salt=ClientHello.random[0..20],
//! info="REALITY")，nonce = random[20..32]，AAD = session_id
//! 置零后的整个 ClientHello 报文，密文+tag 恰好填满 32 字节
//! session_id。服务端验通后以临时 Ed25519 证书完成握手，证书
//! signature 字段是 HMAC-SHA512(authKey, 证书公钥)，客户端据此
//! 验证服务端身份（而非 CA 链）。
//!
//! 本模块实现并测试上述认证原语（pbk/shortId 解析、X25519、
//! HKDF、session_id 密封/开启、证书 HMAC 校验）。
//!
//! **完整连接未实现，配置出现时明确报错**，卡点：
//! 1. 系统 TLS（NWConnection/sec_protocol）与 rustls 都不暴露
//!    「自选 X25519 key_share 私钥 + 指定 session_id + 自定义
//!    证书校验」三件套，无法在既有 TLS 栈上拼出 REALITY 握手；
//! 2. 完整实现需自研 TLS 1.3 客户端 record/key-schedule 层
//!    （ClientHello 构造、ServerHello 解析、握手密钥派生、
//!    EncryptedExtensions/Certificate/CertificateVerify/Finished
//!    解密校验、应用数据 AEAD），且 uTLS 指纹（fp=chrome 等）
//!    需复刻浏览器 ClientHello 扩展集与顺序；
//! 3. 新版服务端可能要求 X25519MLKEM768 混合 key_share，
//!    自研栈还需 ML-KEM；
//! 4. 无真实 REALITY 服务端可互通实测，自研 TLS 栈未经互通
//!    验证就上线有安全与可用性风险。
//! 后续方向：在本 crate 内以 rustls 的底层密码原语（ring）为
//! 基础补自研 TLS 1.3 客户端，或等 rustls 暴露 key_share/session
//! 定制 API。Swift 侧见 Upstream 的 REALITY 明确报错。

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealityError {
    BadPublicKey(String),
    BadShortId(String),
    SealFailed,
    OpenFailed,
}

impl std::fmt::Display for RealityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RealityError::BadPublicKey(m) => write!(f, "REALITY pbk 无效：{m}"),
            RealityError::BadShortId(m) => write!(f, "REALITY sid 无效：{m}"),
            RealityError::SealFailed => write!(f, "REALITY session_id 密封失败"),
            RealityError::OpenFailed => write!(f, "REALITY session_id 开启失败"),
        }
    }
}
impl std::error::Error for RealityError {}

/// base64url（无填充）解码，容忍标准字母表与填充。
pub fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(s.len() * 3 / 4 + 3);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            vals.push((acc >> bits) as u8);
        }
    }
    Some(vals)
}

/// 解析 pbk：32 字节 X25519 公钥的 base64url（43 字符）。
pub fn parse_public_key(pbk: &str) -> Result<[u8; 32], RealityError> {
    let bytes = base64url_decode(pbk.trim())
        .ok_or_else(|| RealityError::BadPublicKey("非 base64url".into()))?;
    if bytes.len() != 32 {
        return Err(RealityError::BadPublicKey(format!(
            "应为 32 字节，实际 {} 字节",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// 解析 sid：偶数长度 hex（0..16 字符），右补零到 8 字节。
/// 空 sid 为全零（服务端 shortIds 须含空串才可用）。
pub fn parse_short_id(sid: &str) -> Result<[u8; 8], RealityError> {
    let s = sid.trim();
    if s.len() % 2 != 0 || s.len() > 16 {
        return Err(RealityError::BadShortId(
            "应为偶数长度且不超过 16 个 hex 字符".into(),
        ));
    }
    let mut out = [0u8; 8];
    for i in 0..s.len() / 2 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| RealityError::BadShortId("含非 hex 字符".into()))?;
    }
    Ok(out)
}

/// REALITY authKey 派生：HKDF-SHA256(IKM=shared, salt=random[0..20],
/// info="REALITY") -> 32 字节。
pub fn derive_auth_key(shared: &[u8; 32], client_random: &[u8; 32]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(&client_random[..20]), shared);
    let mut out = [0u8; 32];
    hk.expand(b"REALITY", &mut out)
        .expect("HKDF expand 32 bytes never fails");
    out
}

/// session_id 明文前 16 字节：版本（本实现报 1.8.0 量级占位，
/// 服务端只校验大版本范围）+ 时间戳 + shortId。
pub fn session_plaintext(unix_time: u32, short_id: &[u8; 8]) -> [u8; 16] {
    let mut plain = [0u8; 16];
    plain[0] = 1;
    plain[1] = 8;
    plain[2] = 0;
    plain[3] = 0;
    plain[4..8].copy_from_slice(&unix_time.to_be_bytes());
    plain[8..16].copy_from_slice(short_id);
    plain
}

/// 密封 session_id：AES-256-GCM(authKey, nonce=random[20..32],
/// AAD=session_id 置零的 ClientHello)，输出 32 字节
/// （16 密文 + 16 tag）。
pub fn seal_session_id(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    plaintext: &[u8; 16],
    client_hello_zeroed_session: &[u8],
) -> Result<[u8; 32], RealityError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(auth_key));
    let nonce = Nonce::from_slice(&client_random[20..32]);
    let sealed = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: client_hello_zeroed_session,
            },
        )
        .map_err(|_| RealityError::SealFailed)?;
    if sealed.len() != 32 {
        return Err(RealityError::SealFailed);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&sealed);
    Ok(out)
}

/// 开启 session_id（服务端侧/测试用；客户端正常不调用）。
pub fn open_session_id(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    sealed: &[u8; 32],
    client_hello_zeroed_session: &[u8],
) -> Result<[u8; 16], RealityError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(auth_key));
    let nonce = Nonce::from_slice(&client_random[20..32]);
    let plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: sealed,
                aad: client_hello_zeroed_session,
            },
        )
        .map_err(|_| RealityError::OpenFailed)?;
    if plain.len() != 16 {
        return Err(RealityError::OpenFailed);
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&plain);
    Ok(out)
}

/// 客户端临时 X25519 密钥对 + 与服务端 pbk 的共享秘密。
/// 返回 (临时公钥, authKey)。临时私钥不出本函数。
pub fn client_auth_key(
    ephemeral_private: [u8; 32],
    server_public: &[u8; 32],
    client_random: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let secret = StaticSecret::from(ephemeral_private);
    let public = PublicKey::from(&secret);
    let shared = secret.diffie_hellman(&PublicKey::from(*server_public));
    (
        *public.as_bytes(),
        derive_auth_key(shared.as_bytes(), client_random),
    )
}

/// 服务端证书校验原语：证书 signature 字段应为
/// HMAC-SHA512(authKey, ed25519 公钥)。常量时间比较。
pub fn verify_cert_hmac(auth_key: &[u8; 32], cert_public_key: &[u8], signature: &[u8]) -> bool {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key)
        .expect("HMAC accepts any key length");
    mac.update(cert_public_key);
    mac.verify_slice(signature).is_ok()
}

/// 计算证书 HMAC（测试/服务端模拟用）。
pub fn cert_hmac(auth_key: &[u8; 32], cert_public_key: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key)
        .expect("HMAC accepts any key length");
    mac.update(cert_public_key);
    mac.finalize().into_bytes().to_vec()
}
