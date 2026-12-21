//! VLESS REALITY 认证原语（公开规范互操作实现）。
//!
//! REALITY 线上机制（公开资料）：客户端发 TLS 1.3 ClientHello，
//! SNI 为借用站点域名；legacy session_id 32 字节中前 16 字节是
//! 明文结构 `[ver 3][0][unixTime 4 BE][shortId 8]`，用
//! AES-256-GCM 密封：密钥 = HKDF-SHA256(IKM=X25519(客户端临时
//! 私钥, 服务端静态公钥 pbk), salt=ClientHello.random[0..20],
//! info="REALITY")，nonce = random[20..32]，AAD = session_id
//! 置零后的整个 ClientHello 握手消息，密文+tag 恰好填满 32
//! 字节 session_id。服务端验通后以临时 Ed25519 证书完成握手，
//! 证书 signature 字段是 HMAC-SHA512(authKey, 证书公钥)，
//! 客户端据此验证服务端身份（而非 CA 链）。
//!
//! 本模块实现认证原语（pbk/shortId 解析、X25519、HKDF、
//! session_id 密封/开启、证书 HMAC 校验）；完整 TLS 1.3
//! 握手与 VLESS 对接见 reality_tls.rs。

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

/// REALITY ML-DSA-65 额外签名（公开线格式，Xray
/// mldsa65Seed/mldsa65Verify、Surge
/// reality-mldsa65-verify、分享链接 pqv）：服务端以
/// ML-DSA-65 私钥对
/// HMAC-SHA512(authKey, ed25519公钥 || ClientHello原始
/// 握手消息 || ServerHello原始握手消息)
/// 签名（ML-DSA context 为空），签名置于临时证书首个
/// 扩展值。客户端配置公钥时必须验通，缺失/不符一律
/// 失败（fail-closed）；未配置则不校验，与未启用该
/// 功能的服务端兼容。
pub fn mldsa65_signed_message(
    auth_key: &[u8; 32],
    cert_public_key: &[u8],
    client_hello: &[u8],
    server_hello: &[u8],
) -> Vec<u8> {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key)
        .expect("HMAC accepts any key length");
    mac.update(cert_public_key);
    mac.update(client_hello);
    mac.update(server_hello);
    mac.finalize().into_bytes().to_vec()
}

/// ML-DSA-65 验签（FIPS 204，RustCrypto ml-dsa 纯 Rust
/// 实现）。公钥须 1952 字节、签名须 3309 字节。
pub fn verify_mldsa65(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey};
    if public_key.len() != crate::config::MLDSA65_PUBLIC_KEY_LEN {
        return Err(format!(
            "reality-mldsa65-verify 公钥应为 {} 字节，实际 {} 字节",
            crate::config::MLDSA65_PUBLIC_KEY_LEN,
            public_key.len()
        ));
    }
    if signature.len() != crate::config::MLDSA65_SIGNATURE_LEN {
        return Err(format!(
            "服务端 ML-DSA-65 签名应为 {} 字节，实际 {} 字节（服务端可能未启用 mldsa65Seed）",
            crate::config::MLDSA65_SIGNATURE_LEN,
            signature.len()
        ));
    }
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
        .map_err(|_| "reality-mldsa65-verify 公钥编码无效".to_string())?;
    let verifying_key = VerifyingKey::<MlDsa65>::decode(&encoded);
    let signature = Signature::<MlDsa65>::try_from(signature)
        .map_err(|_| "服务端 ML-DSA-65 签名编码无效".to_string())?;
    verifying_key
        .verify(message, &signature)
        .map_err(|_| "REALITY ML-DSA-65 签名校验失败".to_string())
}

#[cfg(test)]
mod mldsa65_tests {
    use super::*;
    use ml_dsa::{Keypair, Signer, SigningKey};

    #[test]
    fn mldsa65_verify_roundtrip_and_tamper() {
        // 固定 seed 派生密钥对（仅测试）。
        let seed = ml_dsa::Seed::from([7u8; 32]);
        let signing = SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed);
        let public = signing.verifying_key().encode();
        assert_eq!(public.len(), crate::config::MLDSA65_PUBLIC_KEY_LEN);
        let auth_key = [3u8; 32];
        let message = mldsa65_signed_message(
            &auth_key,
            &[9u8; 32],
            b"client-hello-raw",
            b"server-hello-raw",
        );
        let signature = signing.sign(&message).encode();
        assert_eq!(
            signature.len(),
            crate::config::MLDSA65_SIGNATURE_LEN
        );
        verify_mldsa65(&public, &message, &signature).unwrap();
        // 篡改消息（换 ClientHello）必须失败。
        let tampered = mldsa65_signed_message(
            &auth_key,
            &[9u8; 32],
            b"other-client-hello",
            b"server-hello-raw",
        );
        assert!(verify_mldsa65(&public, &tampered, &signature).is_err());
        // 错误公钥必须失败。
        let other = SigningKey::<ml_dsa::MlDsa65>::from_seed(
            &ml_dsa::Seed::from([8u8; 32]),
        );
        assert!(verify_mldsa65(
            &other.verifying_key().encode(),
            &message,
            &signature
        )
        .is_err());
        // 长度错误明确报错。
        assert!(verify_mldsa65(&public[..100], &message, &signature)
            .is_err());
        assert!(verify_mldsa65(&public, &message, &signature[..100])
            .is_err());
    }
}
