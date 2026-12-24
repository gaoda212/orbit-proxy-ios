//! 批次 D 共享 TLS 客户端辅助：仍只用 rustls（ring 后端）一套
//! 栈，tokio-rustls 仅把 rustls 接到 tokio TCP，不引入第二套
//! TLS 实现。TrustTunnel（H2 over TLS）、Tailscale 控制面
//! （/key 与 ts2021 upgrade）、DERP（TLS upgrade）共用。
//!
//! 证书校验模式：
//! - 默认 webpki-roots 公共根 + SNI 校验；
//! - skip_cert_verify：跳过链校验（签名仍校验）；
//! - pin_sha256：叶子证书 SHA-256 pin；
//! - cert_der：叶子证书 DER 与给定 DER 完全一致
//!   （TrustTunnel tt:// certificate 标签语义）；
//! - verify_name：预期证书名与 SNI 分离校验
//!   （Surge server-cert-verify-name）；
//! - sni_off：不发送 SNI 扩展（enable_sni=false），
//!   校验名由调用方传入的 ServerName 决定
//!   （NodeConfig::tls_connect_name：verify-name 或
//!   服务器地址）。
//!
//! 客户端指纹（Surge client-fingerprint，TCP 类 TLS）：
//! Rust 路径以 rustls provider 塑形——cipher suite /
//! kx group / signature_algorithms 的集合与顺序按
//! Apple/Chromium 浏览器口径排列，Apple/Chromium 不
//! 声明 Ed25519（Ed25519 证书服务端须设 none，与
//! Surge 手册一致）。rustls 的扩展集/顺序/GREASE 无
//! 法与 Apple/BoringSSL 逐字节一致，此处是塑形而非
//! uTLS 级冒充；Swift 系统 TLS 路径才是真 Apple。

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const IO_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Default, Clone)]
pub struct TlsOptions {
    pub skip_cert_verify: bool,
    pub pin_sha256: Option<[u8; 32]>,
    pub cert_der: Option<Vec<u8>>,
    pub alpn: Vec<Vec<u8>>,
    /// 自定义 TLS client_random（TrustTunnel
    /// client-random-prefix/auth-key 线格式）。rustls 无直接
    /// API，经自定义 CryptoProvider.secure_random 注入，
    /// 见下方 CraftedRandom；Some 时建连必须经 tls_wrap 或
    /// arm_client_random 持锁完成握手。
    pub client_random: Option<[u8; 32]>,
    /// sni=off：不发送 SNI 扩展。校验名 = 调用方传入的
    /// ServerName（tls_connect_name 已解析为
    /// verify-name 或服务器地址）。
    pub sni_off: bool,
    /// 预期证书名（server-cert-verify-name）；空 = 按
    /// ServerName 校验。非空且未 skip/pin 时，链校验改
    /// 用此名（SNI 不受影响）。
    pub verify_name: String,
    /// 生效的客户端指纹（apply_fingerprint 为真时塑形）。
    pub fingerprint: crate::config::ClientFingerprint,
    /// 是否按 fingerprint 塑形 provider。TCP 类 TLS 节点
    /// 为真；QUIC（自建 ClientHello、Surge 忽略指纹）与
    /// 内部控制面连接为假，保持 rustls 缺省（含
    /// Ed25519 声明）。
    pub apply_fingerprint: bool,
}

impl TlsOptions {
    /// TCP 类 TLS 节点的统一选项：SNI=off / 预期证书名 /
    /// pin / 指纹全部从 NodeConfig 取，ALPN 由调用方按
    /// 协议语义算好（见 tcp_alpn）。
    pub fn from_node(
        cfg: &crate::config::NodeConfig,
        alpn: Vec<Vec<u8>>,
    ) -> Self {
        TlsOptions {
            skip_cert_verify: cfg.skip_cert_verify,
            pin_sha256: crate::config::parse_pin_sha256(&cfg.pin_sha256),
            alpn,
            sni_off: cfg.sni_is_off(),
            verify_name: cfg.cert_verify_name.trim().to_string(),
            fingerprint: cfg.effective_client_fingerprint(),
            apply_fingerprint: true,
            ..Default::default()
        }
    }

    /// QUIC 节点选项：指纹不塑形（Surge：QUIC 自建
    /// ClientHello、忽略 client-fingerprint），其余同
    /// from_node。ALPN 缺省 h3（cfg.alpn_list）。
    pub fn from_node_quic(cfg: &crate::config::NodeConfig) -> Self {
        let mut opts = Self::from_node(cfg, cfg.alpn_list());
        opts.apply_fingerprint = false;
        opts
    }
}

/// TCP 类 TLS 的 ALPN 决定（Surge 口径）：
/// - 节点显式 alpn 优先；required（如 h2）不在显式
///   列表中则明确报错，不静默改写；
/// - required 协议（h2-connect/naive https/trusttunnel
///   http2/gRPC）缺省只报 required；
/// - HTTPS 代理 / WebSocket 缺省只报 http/1.1；
/// - 其余（trojan/vmess/vless/anytls/socks5-tls）指纹
///   非 none 时报 h2,http/1.1，none 时不发 ALPN。
pub fn tcp_alpn(
    cfg: &crate::config::NodeConfig,
    required: Option<&str>,
    http1_only: bool,
) -> Result<Vec<Vec<u8>>, String> {
    if !cfg.alpn.is_empty() {
        if let Some(required) = required {
            if !cfg.alpn.iter().any(|a| a == required) {
                return Err(format!(
                    "alpn={} 不含本协议必需的 {required}，拒绝连接",
                    cfg.alpn.join(",")
                ));
            }
        }
        return Ok(cfg
            .alpn
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect());
    }
    if let Some(required) = required {
        return Ok(vec![required.as_bytes().to_vec()]);
    }
    if cfg.effective_client_fingerprint()
        == crate::config::ClientFingerprint::None
    {
        return Ok(Vec::new());
    }
    if http1_only {
        return Ok(vec![b"http/1.1".to_vec()]);
    }
    Ok(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
}

// MARK: - client_random 注入（自定义 SecureRandom）
//
// rustls 0.23 ClientHelloInput::new 的 secure_random 填充
// 顺序（Cargo.lock 锁定版本，client/hs.rs）：
// - TCP/TLS1.3：fill(32)=legacy session_id，fill(2)=GREASE
//   种子，fill(32)=client_random；
// - QUIC：session_id 为空，fill(2)，fill(32)=client_random。
// 故状态机按首个填充长度区分：首填 32 为 TCP（跳过，
// 第二个 32 才是 random），首填 2 为 QUIC（下一个 32
// 即 random）。其余填充一律走 ring 真随机，绝不复用
// crafted 字节充当密钥材料。
// 全局单槽 + 建连锁：crafted random 只在握手窗口内
// armed，持锁串行化此类建连（会话建立低频，可接受），
// 避免并发握手串话。guard drop 即 disarm，失败路径
// 不残留。

struct PendingRandom {
    random: [u8; 32],
    /// 0=未见填充，1=已跳过 session_id（TCP），2=已注入。
    stage: u8,
}

static PENDING_RANDOM: std::sync::Mutex<Option<PendingRandom>> =
    std::sync::Mutex::new(None);
static CLIENT_RANDOM_DIAL_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[derive(Debug)]
struct CraftedRandom;

impl rustls::crypto::SecureRandom for CraftedRandom {
    fn fill(
        &self,
        buf: &mut [u8],
    ) -> Result<(), rustls::crypto::GetRandomFailed> {
        {
            let mut pending = PENDING_RANDOM.lock().unwrap();
            if let Some(state) = pending.as_mut() {
                match (state.stage, buf.len()) {
                    // TCP 首填 32 = session_id：真随机填充，
                    // 仅推进状态。
                    (0, 32) => state.stage = 1,
                    // QUIC 首填 2 = GREASE 种子：真随机，
                    // 下一个 32 即 random。
                    (0, 2) => state.stage = 1,
                    // TCP 的 GREASE 种子（stage 已为 1）。
                    (1, 2) => {}
                    (1, 32) => {
                        buf.copy_from_slice(&state.random);
                        state.stage = 2;
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
        ring::rand::SecureRandom::fill(
            &ring::rand::SystemRandom::new(),
            buf,
        )
        .map_err(|_| rustls::crypto::GetRandomFailed)
    }
}

static CRAFTED_RANDOM: CraftedRandom = CraftedRandom;

/// 持锁 armed 一个 crafted client_random，直到 guard
/// drop（握手完成/失败）。QUIC 建连（TrustTunnel H3）
/// 在 connect 前 arm、连接建立后 drop。
pub struct ClientRandomGuard {
    _lock: tokio::sync::MutexGuard<'static, ()>,
}

impl Drop for ClientRandomGuard {
    fn drop(&mut self) {
        *PENDING_RANDOM.lock().unwrap() = None;
    }
}

pub async fn arm_client_random(random: [u8; 32]) -> ClientRandomGuard {
    let lock = CLIENT_RANDOM_DIAL_LOCK.lock().await;
    *PENDING_RANDOM.lock().unwrap() = Some(PendingRandom {
        random,
        stage: 0,
    });
    ClientRandomGuard { _lock: lock }
}

/// crafted random 是否已被握手消费（测试/诊断用）。
pub fn client_random_consumed() -> bool {
    PENDING_RANDOM
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|s| s.stage == 2)
}

/// 指纹对应的 signature_algorithms 顺序。Apple/Chromium
/// 不声明 Ed25519（Surge 手册：Ed25519 证书服务端须把
/// client-fingerprint 设为 none）；none 恢复 rustls
/// 缺省（含 Ed25519）。链校验算法集（all）保持完整，
/// 只塑形对外声明的 mapping。
fn fingerprint_sig_algs(
    fp: crate::config::ClientFingerprint,
) -> rustls::crypto::WebPkiSupportedAlgorithms {
    use crate::config::ClientFingerprint as Fp;
    use rustls::SignatureScheme as S;
    let base = rustls::crypto::ring::default_provider()
        .signature_verification_algorithms;
    if fp == Fp::None {
        return base;
    }
    // Apple（Safari）与 Chromium 的 sigalgs 前段顺序
    // 实际一致：ECDSA P-256、RSA-PSS/PKCS1 SHA-256、
    // ECDSA P-384、SHA-384 组、SHA-512 组。
    let order = [
        S::ECDSA_NISTP256_SHA256,
        S::RSA_PSS_SHA256,
        S::RSA_PKCS1_SHA256,
        S::ECDSA_NISTP384_SHA384,
        S::RSA_PSS_SHA384,
        S::RSA_PKCS1_SHA384,
        S::RSA_PSS_SHA512,
        S::RSA_PKCS1_SHA512,
    ];
    static APPLE: std::sync::OnceLock<
        rustls::crypto::WebPkiSupportedAlgorithms,
    > = std::sync::OnceLock::new();
    *APPLE.get_or_init(|| {
        let mapping: Vec<(
            S,
            &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm],
        )> = order
            .iter()
            .filter_map(|scheme| {
                base.mapping
                    .iter()
                    .find(|(s, _)| s == scheme)
                    .map(|(s, algs)| (*s, *algs))
            })
            .collect();
        rustls::crypto::WebPkiSupportedAlgorithms {
            all: base.all,
            mapping: Box::leak(mapping.into_boxed_slice()),
        }
    })
}

/// verifier 对外声明的签名方案（与 provider mapping
/// 同口径；skip/pin verifier 也须一致，否则 sigalgs
/// 扩展与指纹脱节）。
fn verifier_schemes(
    opts: &TlsOptions,
) -> Vec<rustls::SignatureScheme> {
    if opts.apply_fingerprint {
        fingerprint_sig_algs(opts.fingerprint).supported_schemes()
    } else {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn provider_for(opts: &TlsOptions) -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    if opts.client_random.is_some() {
        provider.secure_random = &CRAFTED_RANDOM;
    }
    // X25519MLKEM768 置于 kx_groups 首位：部分服务端
    // （如 volto MASQUE）只接受后量子混合组，ring 默认
    // provider 无此组时握手 NO_SHARED_GROUP（实测）。
    // 其余组保留，普通服务端仍可协商经典组。
    let mut groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> =
        vec![&X25519_MLKEM768];
    groups.extend(provider.kx_groups.iter().copied());
    if opts.apply_fingerprint
        && opts.fingerprint != crate::config::ClientFingerprint::None
    {
        // 浏览器 supported_groups 顺序：MLKEM 混合组、
        // X25519、P-256、P-384（ring 无 P-521/FFDHE，
        // 如实缺席）。
        use rustls::NamedGroup as G;
        let order = [
            G::X25519MLKEM768,
            G::X25519,
            G::secp256r1,
            G::secp384r1,
        ];
        groups.sort_by_key(|g| {
            order
                .iter()
                .position(|o| *o == g.name())
                .unwrap_or(usize::MAX)
        });
        // cipher suites 浏览器顺序：TLS1.3 AES-128、
        // AES-256、ChaCha20；TLS1.2 ECDSA/RSA 的
        // AES-128、AES-256、ChaCha20 交错。
        use rustls::CipherSuite as C;
        let suite_order = [
            C::TLS13_AES_128_GCM_SHA256,
            C::TLS13_AES_256_GCM_SHA384,
            C::TLS13_CHACHA20_POLY1305_SHA256,
            C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            C::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            C::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            C::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            C::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ];
        provider.cipher_suites.sort_by_key(|s| {
            suite_order
                .iter()
                .position(|o| *o == s.suite())
                .unwrap_or(usize::MAX)
        });
        provider.signature_verification_algorithms =
            fingerprint_sig_algs(opts.fingerprint);
    }
    provider.kx_groups = groups;
    Arc::new(provider)
}

// MARK: - X25519MLKEM768（draft-ietf-tls-ecdhe-mlkem）
//
// ring 无 ML-KEM，用已有 ml-kem + x25519-dalek 实现
// rustls SupportedKxGroup：client share =
// ML-KEM768 encapsulation key(1184) || X25519(32)，
// server share = ML-KEM ciphertext(1088) || X25519(32)，
// shared secret = ML-KEM ss(32) || X25519 ss(32)。

#[derive(Debug)]
struct X25519MlKem768;

static X25519_MLKEM768: X25519MlKem768 = X25519MlKem768;

struct ActiveX25519MlKem768 {
    mlkem_dk: <ml_kem::MlKem768 as ml_kem::KemCore>::DecapsulationKey,
    x_secret: x25519_dalek::StaticSecret,
    pub_key: Vec<u8>,
}

impl rustls::crypto::SupportedKxGroup for X25519MlKem768 {
    fn start(
        &self,
    ) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error>
    {
        use ml_kem::{EncodedSizeUser, KemCore};
        let mut rng = rand_core::OsRng;
        let (dk, ek) = ml_kem::MlKem768::generate(&mut rng);
        let x_secret = x25519_dalek::StaticSecret::from(
            <[u8; 32]>::try_from(crate::random_bytes(32).as_slice())
                .unwrap(),
        );
        let x_public = x25519_dalek::PublicKey::from(&x_secret);
        let mut pub_key = ek.as_bytes().to_vec();
        pub_key.extend_from_slice(x_public.as_bytes());
        Ok(Box::new(ActiveX25519MlKem768 {
            mlkem_dk: dk,
            x_secret,
            pub_key,
        }))
    }
    fn ffdhe_group(
        &self,
    ) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }
    fn name(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::X25519MLKEM768
    }
    fn usable_for_version(
        &self,
        version: rustls::ProtocolVersion,
    ) -> bool {
        version == rustls::ProtocolVersion::TLSv1_3
    }
}

impl rustls::crypto::ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
        if peer_pub_key.len() != 1088 + 32 {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        use kem::Decapsulate;
        let ct = ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(
            &peer_pub_key[..1088],
        )
        .map_err(|_| {
            rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            )
        })?;
        let mlkem_ss = self.mlkem_dk.decapsulate(&ct).map_err(|_| {
            rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            )
        })?;
        let mut x_bytes = [0u8; 32];
        x_bytes.copy_from_slice(&peer_pub_key[1088..]);
        let x_ss = self.x_secret.diffie_hellman(
            &x25519_dalek::PublicKey::from(x_bytes),
        );
        let mut secret = mlkem_ss.to_vec();
        secret.extend_from_slice(x_ss.as_bytes());
        Ok(rustls::crypto::SharedSecret::from(secret))
    }
    fn hybrid_component(
        &self,
    ) -> Option<(rustls::NamedGroup, &[u8])> {
        // 经典半部可单独被选中（HRR 降级到 X25519）。
        Some((rustls::NamedGroup::X25519, &self.pub_key[1184..]))
    }
    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<rustls::crypto::SharedSecret, rustls::Error> {
        if peer_pub_key.len() != 32 {
            return Err(rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        let mut x_bytes = [0u8; 32];
        x_bytes.copy_from_slice(peer_pub_key);
        let x_ss = self.x_secret.diffie_hellman(
            &x25519_dalek::PublicKey::from(x_bytes),
        );
        Ok(rustls::crypto::SharedSecret::from(
            x_ss.as_bytes().to_vec(),
        ))
    }
    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }
    fn ffdhe_group(
        &self,
    ) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }
    fn group(&self) -> rustls::NamedGroup {
        rustls::NamedGroup::X25519MLKEM768
    }
}

#[derive(Debug)]
struct SkipVerifier {
    schemes: Vec<rustls::SignatureScheme>,
}
impl rustls::client::danger::ServerCertVerifier for SkipVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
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
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.schemes.clone()
    }
}

#[derive(Debug)]
struct PinVerifier {
    pin_sha256: Option<[u8; 32]>,
    cert_der: Option<Vec<u8>>,
    schemes: Vec<rustls::SignatureScheme>,
}

/// 预期证书名 verifier：链校验委托 WebPkiServerVerifier，
/// 但名称校验改用配置的 verify-name 而非 SNI
/// （server-cert-verify-name 与 sni 分离；sni=off 时
/// ServerName 本就是 verify-name/host，此路径主要服务
/// 自定义 SNI + 不同预期证书名）。
#[derive(Debug)]
struct VerifyNameVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    verify_name: rustls::pki_types::ServerName<'static>,
}
impl rustls::client::danger::ServerCertVerifier for VerifyNameVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            &self.verify_name,
            ocsp,
            now,
        )
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
impl rustls::client::danger::ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if let Some(der) = &self.cert_der {
            if end_entity.as_ref() != der.as_slice() {
                return Err(rustls::Error::General(
                    "服务端叶子证书与配置 certificate DER 不符".into(),
                ));
            }
        }
        if let Some(pin) = &self.pin_sha256 {
            use sha2::Digest;
            let hash = sha2::Sha256::digest(end_entity.as_ref());
            if hash.as_slice() != pin.as_slice() {
                return Err(rustls::Error::General(
                    "pinSHA256 与服务端证书不符".into(),
                ));
            }
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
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
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.schemes.clone()
    }
}

/// ClientConfig 缓存键（client_random 除外，见下）：
/// 校验模式 + pin + DER + ALPN + sni_off + verify_name
/// + 指纹塑形。任一不同都不得复用（否则会串用 SNI/
/// 校验名/指纹语义）。
type TlsConfigKey = (
    bool,
    Option<[u8; 32]>,
    Option<Vec<u8>>,
    Vec<Vec<u8>>,
    bool,
    String,
    crate::config::ClientFingerprint,
    bool,
);

fn tls_config_cache() -> &'static std::sync::Mutex<
    std::collections::HashMap<TlsConfigKey, Arc<rustls::ClientConfig>>,
> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<
                TlsConfigKey,
                Arc<rustls::ClientConfig>,
            >,
        >,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(Default::default()))
}

/// 构造（或复用）rustls ClientConfig。
///
/// 此前每次建连新建 config：webpki-roots 整表克隆一遍，且
/// rustls 默认的会话恢复票据缓存随 config 一起新建——票据
/// 永远跨不过一次连接，会话恢复实际从未发生。按校验模式
/// + ALPN 缓存共享 config 后，roots 只建一次、同类连接
/// 共享票据缓存（TLS1.3 PSK 省证书链传输与校验 CPU，
/// TLS1.2 恢复省一 RTT）。缓存上限 16 条，超限整体清空
/// （配置种类本就个位数，清空重建代价可忽略）。
///
/// client_random（crafted）不走缓存：其 provider 带全局
/// armed 状态机，且与 PSK 恢复的交互未经实测，保持原
/// 每次新建语义。
pub fn build_rustls_config(opts: &TlsOptions) -> Arc<rustls::ClientConfig> {
    if opts.client_random.is_none() {
        let key: TlsConfigKey = (
            opts.skip_cert_verify,
            opts.pin_sha256,
            opts.cert_der.clone(),
            opts.alpn.clone(),
            opts.sni_off,
            opts.verify_name.clone(),
            opts.fingerprint,
            opts.apply_fingerprint,
        );
        if let Ok(cache) = tls_config_cache().lock() {
            if let Some(config) = cache.get(&key) {
                return config.clone();
            }
        }
        let config = build_rustls_config_uncached(opts, None)
            .expect("no ECH cannot fail");
        if let Ok(mut cache) = tls_config_cache().lock() {
            if cache.len() >= 16 {
                cache.clear();
            }
            cache.insert(key, config.clone());
        }
        return config;
    }
    build_rustls_config_uncached(opts, None).expect("no ECH cannot fail")
}

/// 带 ECH 的 ClientConfig（QUIC/MASQUE 用；ECH 模式由
/// quic_client::ech_mode 按节点配置构造）。不走缓存：
/// GREASE 随机量与真 ECH 配置都不宜跨连接复用同一
/// config 语义。
pub fn build_rustls_config_with_ech(
    opts: &TlsOptions,
    ech_mode: Option<rustls::client::EchMode>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    if ech_mode.is_none() {
        return Ok(build_rustls_config(opts));
    }
    build_rustls_config_uncached(opts, ech_mode)
}

fn build_rustls_config_uncached(
    opts: &TlsOptions,
    ech_mode: Option<rustls::client::EchMode>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = provider_for(opts);
    let builder =
        rustls::ClientConfig::builder_with_provider(provider.clone());
    let builder = match ech_mode {
        Some(mode) => builder
            .with_ech(mode)
            .map_err(|e| format!("ECH 启用失败：{e}"))?,
        None => builder
            .with_safe_default_protocol_versions()
            .expect("TLS versions"),
    };
    let mut config = if opts.skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerifier {
                schemes: verifier_schemes(opts),
            }))
            .with_no_client_auth()
    } else if opts.pin_sha256.is_some() || opts.cert_der.is_some() {
        // pin/DER 完全一致校验优先于名称校验（verify_name
        // 在 pin 模式下不参与，与 Surge pin 语义一致）。
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier {
                pin_sha256: opts.pin_sha256,
                cert_der: opts.cert_der.clone(),
                schemes: verifier_schemes(opts),
            }))
            .with_no_client_auth()
    } else if !opts.verify_name.is_empty() {
        let roots = Arc::new(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        });
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            roots, provider,
        )
        .build()
        .expect("webpki roots non-empty");
        let verify_name =
            rustls::pki_types::ServerName::try_from(opts.verify_name.as_str())
                .map(|n| n.to_owned())
                .unwrap_or_else(|_| {
                    // 配置校验已拦截非法形态；此处兜底用原样
                    // DNS 名构造失败则退化为不匹配名，握手
                    // 必然失败而非静默放行。
                    rustls::pki_types::ServerName::try_from(
                        "invalid.verify-name",
                    )
                    .unwrap()
                    .to_owned()
                });
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(
                VerifyNameVerifier { inner, verify_name },
            ))
            .with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        builder
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    config.alpn_protocols = opts.alpn.clone();
    // sni=off：不发送 SNI 扩展；ServerName 仅作校验名
    // （verify-name 或服务器地址，见 tls_connect_name）。
    config.enable_sni = !opts.sni_off;
    Ok(Arc::new(config))
}

/// 数据面 HTTP/2 客户端 builder（h2 CONNECT / Naive /
/// CONNECT-UDP / gRPC 隧道共用）。
///
/// h2 crate 默认流窗口与连接窗口均为 65535：回程吞吐被
/// 窗口/RTT 封顶（200ms RTT 时约 2.6Mbps），与链路带宽
/// 无关。流窗口 256KiB、连接窗口 1MiB 后，200ms RTT 下
/// 单流上限约 10Mbps、连接合计约 40Mbps；窗口是信用额
/// 度而非预分配，实际缓冲只随对端发送与本地消费速度差
/// 增长，且各接收点均逐块 release_capacity。此前
/// 1MiB/4MiB 在多条 h2 连接（naive/anytls/
/// h2-connect/gRPC 各自建连）叠加时理论缓冲可达
/// 数十 MiB，与隧道峰值 ≤50MB 硬指标冲突，故下调
/// 与 QUIC 窗口同量级。
/// TrustTunnel 不用此 builder：其规范 §3.1 固定流窗口
/// 131072（Chrome 指纹），保持原样。
pub fn h2_client_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(256 * 1024);
    builder.initial_connection_window_size(1024 * 1024);
    builder
}

async fn connect_one(
    addr: std::net::SocketAddr,
    tfo: bool,
) -> std::io::Result<tokio::net::TcpStream> {
    connect_one_bind(addr, tfo, None).await
}

/// 源地址绑定版 connect_one：bind_ip 为接口地址
/// （CELLULAR 等出口接口近似，Swift 解析填入）；
/// 绑定族与目标族不一致时忽略绑定（v4 接口地址
/// 连 v6 目标无意义，调用方 fallback 语义决定
/// 是否报错——此处仅在同族时绑定）。
async fn connect_one_bind(
    addr: std::net::SocketAddr,
    tfo: bool,
    bind_ip: Option<std::net::IpAddr>,
) -> std::io::Result<tokio::net::TcpStream> {
    let bind_ip = bind_ip.filter(|ip| ip.is_ipv6() == addr.is_ipv6());
    if !tfo && bind_ip.is_none() {
        return tokio::net::TcpStream::connect(addr).await;
    }
    // TCP Fast Open：建 socket 后 setsockopt(TCP_FASTOPEN)
    // 再 connect，首包数据可随 SYN 发出；系统不支持时
    // setsockopt 失败忽略、回退普通连接语义。
    let socket = if addr.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn setsockopt(fd: i32, level: i32, name: i32,
                          value: *const std::ffi::c_void,
                          len: u32) -> i32;
        }
        let one: i32 = 1;
        // IPPROTO_TCP=6；TCP_FASTOPEN Darwin=0x105, Linux=23。
        #[cfg(target_os = "linux")]
        let opt: i32 = 23;
        #[cfg(not(target_os = "linux"))]
        let opt: i32 = 0x105;
        unsafe {
            setsockopt(socket.as_raw_fd(), 6, opt,
                       &one as *const i32 as *const std::ffi::c_void, 4);
        }
    }
    if let Some(ip) = bind_ip {
        socket.bind(std::net::SocketAddr::new(ip, 0))?;
    }
    socket.connect(addr).await
}

/// TCP 连接到 host:port（逐个尝试解析结果）。
pub async fn tcp_connect(
    host: &str,
    port: u16,
) -> Result<tokio::net::TcpStream, String> {
    tcp_connect_opts(host, port, false, "").await
}

/// ip-version 枚举是否合法（空 = 未声明）。大小写/首尾
/// 空白不敏感，与 filter_sort 的归一口径一致。
pub(crate) fn valid_ip_version(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "" | "prefer-ipv4"
            | "prefer-ipv6"
            | "v4-only"
            | "v6-only"
            | "ipv4-only"
            | "ipv6-only"
    )
}

/// 按 ip-version 过滤/排序地址（TCP 拨号、Tailscale
/// MagicDNS/本地解析、SS UDP 共用同一口径，避免各处
/// 语义漂移）。prefer_ipv6 仅在 ip_version 未声明时作
/// 偏好（Tailscale prefer-ipv6 布尔参数）；None 表示
/// 保持解析器原始顺序。未知枚举不做过滤（由配置校验
/// 层拒绝，见 tailscale::validate_config）。
pub(crate) fn filter_sort_by_family<T>(
    mut addrs: Vec<T>,
    ip_version: &str,
    prefer_ipv6: Option<bool>,
    is_ipv6: impl Fn(&T) -> bool,
) -> Vec<T> {
    match ip_version.trim().to_ascii_lowercase().as_str() {
        "v4-only" | "ipv4-only" => addrs.retain(|a| !is_ipv6(a)),
        "v6-only" | "ipv6-only" => addrs.retain(|a| is_ipv6(a)),
        "prefer-ipv6" => {
            addrs.sort_by_key(|a| if is_ipv6(a) { 0 } else { 1 })
        }
        "prefer-ipv4" => {
            addrs.sort_by_key(|a| if is_ipv6(a) { 1 } else { 0 })
        }
        "" => match prefer_ipv6 {
            Some(true) => {
                addrs.sort_by_key(|a| if is_ipv6(a) { 0 } else { 1 })
            }
            Some(false) => {
                addrs.sort_by_key(|a| if is_ipv6(a) { 1 } else { 0 })
            }
            None => {}
        },
        _ => {}
    }
    addrs
}

pub(crate) fn filter_sort_ips(
    addrs: Vec<std::net::IpAddr>,
    ip_version: &str,
    prefer_ipv6: Option<bool>,
) -> Vec<std::net::IpAddr> {
    filter_sort_by_family(addrs, ip_version, prefer_ipv6, |a| a.is_ipv6())
}

pub(crate) fn filter_sort_socket_addrs(
    addrs: Vec<std::net::SocketAddr>,
    ip_version: &str,
    prefer_ipv6: Option<bool>,
) -> Vec<std::net::SocketAddr> {
    filter_sort_by_family(addrs, ip_version, prefer_ipv6, |a| a.is_ipv6())
}

/// 带 tfo（TCP Fast Open）与 ip-version 地址族过滤/排序的拨号。
pub async fn tcp_connect_opts(
    host: &str,
    port: u16,
    tfo: bool,
    ip_version: &str,
) -> Result<tokio::net::TcpStream, String> {
    let addrs = filter_sort_socket_addrs(
        crate::dns_cache::lookup(host, port).await?,
        ip_version,
        None,
    );
    if addrs.is_empty() {
        return Err(format!("{host} 无符合 ip-version={ip_version} 的地址"));
    }
    let mut last_err = String::new();
    for addr in addrs {
        match tokio::time::timeout(
            IO_TIMEOUT,
            connect_one(addr, tfo),
        )
        .await
        {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = format!("连接 {addr} 失败：{e}"),
            Err(_) => last_err = format!("连接 {addr} 超时"),
        }
    }
    // 全部地址拨号失败：失效缓存，下次建连重新解析（防粘住旧 IP）。
    crate::dns_cache::invalidate(host, port);
    Err(last_err)
}

/// 出口接口绑定拨号（CELLULAR/CELLULAR-ONLY 作
/// underlying-proxy 上一跳、节点 interface=）：
/// bind_ip 非空时先以该源地址绑定建连；fallback
/// 为 true（CELLULAR 偏好语义）时绑定/建连失败
/// 回退默认路由再试，false（CELLULAR-ONLY 必需
/// 语义）时失败即报错。bind_ip 为空且 fallback
/// 为 false 表示必需接口不可用，直接报错不直连。
pub async fn tcp_connect_bind(
    host: &str,
    port: u16,
    bind_ip: &str,
    fallback: bool,
    required: bool,
    ip_version: &str,
) -> Result<tokio::net::TcpStream, String> {
    let bind: Option<std::net::IpAddr> = if bind_ip.is_empty() {
        None
    } else {
        Some(bind_ip.parse().map_err(|_| {
            format!("bind_ip 无效：{bind_ip}")
        })?)
    };
    if bind.is_none() {
        if !required || fallback {
            return tcp_connect_opts(host, port, false, ip_version)
                .await;
        }
        return Err(
            "必需出口接口不可用（无蜂窝接口地址），不回退直连"
                .into(),
        );
    }
    let addrs = filter_sort_socket_addrs(
        crate::dns_cache::lookup(host, port).await?,
        ip_version,
        None,
    );
    let mut last_err = String::new();
    for addr in &addrs {
        match tokio::time::timeout(
            std::time::Duration::from_secs(4),
            connect_one_bind(*addr, false, bind),
        )
        .await
        {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => {
                last_err = format!("经绑定接口连接 {addr} 失败：{e}")
            }
            Err(_) => {
                last_err = format!("经绑定接口连接 {addr} 超时")
            }
        }
    }
    if fallback {
        return tcp_connect_opts(host, port, false, ip_version)
            .await;
    }
    Err(if last_err.is_empty() {
        format!("{host} 无可用地址")
    } else {
        last_err
    })
}

pub type TlsStream<S = tokio::net::TcpStream> =
    tokio_rustls::client::TlsStream<S>;

/// TLS 连接：dial_host:port 建 TCP，server_name 做 SNI/校验
/// （IP 字面量时 rustls 不发 SNI，按 IP SAN 校验）。
pub async fn tls_connect(
    dial_host: &str,
    port: u16,
    server_name: &str,
    opts: &TlsOptions,
) -> Result<TlsStream, String> {
    let tcp = tcp_connect(dial_host, port).await?;
    tls_wrap(tcp, server_name, opts).await
}

pub async fn tls_wrap<S>(
    tcp: S,
    server_name: &str,
    opts: &TlsOptions,
) -> Result<TlsStream<S>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let connector =
        tokio_rustls::TlsConnector::from(build_rustls_config(opts));
    let name = rustls::pki_types::ServerName::try_from(server_name)
        .map_err(|_| format!("TLS server name 无效：{server_name}"))?
        .to_owned();
    // crafted client_random：握手全程持锁 armed。
    let _guard = match opts.client_random {
        Some(random) => Some(arm_client_random(random).await),
        None => None,
    };
    tokio::time::timeout(IO_TIMEOUT, connector.connect(name, tcp))
        .await
        .map_err(|_| format!("TLS 握手超时：{server_name}"))?
        .map_err(|e| format!("TLS 握手失败（{server_name}）：{e}"))
}

/// HTTP/1.1 请求头读取：读到 \r\n\r\n 为止，返回 (状态码,
/// 头文本小写键 map, 头后多读的字节)。upgrade 场景服务端可能
/// 把后续协议字节与 101 头同包发出，多读字节必须交还调用方。
pub async fn read_http_head<S>(
    stream: &mut S,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            let rest = buf[pos + 4..].to_vec();
            return parse_http_head(&head).map(|(s, h)| (s, h, rest));
        }
        if buf.len() > 64 * 1024 {
            return Err("HTTP 响应头过大".into());
        }
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "读取 HTTP 响应头超时".to_string())?
            .map_err(|e| format!("读取 HTTP 响应头失败：{e}"))?;
        if n == 0 {
            return Err("服务端在 HTTP 响应头前关闭连接".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

pub fn parse_http_head(
    head: &str,
) -> Result<(u16, Vec<(String, String)>), String> {
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("HTTP 响应为空")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("HTTP 状态行无效：{status_line}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((
                k.trim().to_ascii_lowercase(),
                v.trim().to_string(),
            ));
        }
    }
    Ok((status, headers))
}

pub fn header<'a>(
    headers: &'a [(String, String)],
    name: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

/// 简单 HTTP/1.1 GET（Connection: close，读到 EOF 或
/// Content-Length 满足），返回 (状态码, body)。仅用于
/// Tailscale 控制面 /key 这类小响应；不支持 chunked 之外
/// 的复杂形态时明确报错（chunked 做基础解码）。
pub async fn http1_get<S>(
    stream: &mut S,
    host_header: &str,
    path: &str,
) -> Result<(u16, Vec<u8>), String>
where
    S: tokio::io::AsyncRead + AsyncWriteExt + Unpin,
{
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\n\
         User-Agent: Orbit/0.1\r\nAccept: application/json\r\n\
         Connection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("发送 HTTP 请求失败：{e}"))?;
    let (status, headers, mut body) = read_http_head(stream).await?;
    let chunked = header(&headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let content_length: Option<usize> =
        header(&headers, "content-length").and_then(|v| v.parse().ok());
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(len) = content_length {
            if body.len() >= len {
                body.truncate(len);
                break;
            }
        }
        if chunked {
            if let Some(decoded) = try_decode_chunked(&body) {
                return Ok((status, decoded));
            }
        }
        if body.len() > 4 * 1024 * 1024 {
            return Err("HTTP 响应过大".into());
        }
        match tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => body.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => {
                return Err(format!("读取 HTTP 响应失败：{e}"))
            }
            Err(_) => return Err("读取 HTTP 响应超时".into()),
        }
    }
    if chunked {
        let decoded = try_decode_chunked(&body)
            .ok_or_else(|| "chunked 响应不完整".to_string())?;
        return Ok((status, decoded));
    }
    Ok((status, body))
}

/// chunked 解码：完整（含 0 块）才返回 Some。
pub fn try_decode_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = find_subslice(&data[pos..], b"\r\n")? + pos;
        let size_str =
            std::str::from_utf8(&data[pos..line_end]).ok()?.trim();
        let size =
            usize::from_str_radix(size_str.split(';').next()?, 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            return Some(out);
        }
        if data.len() < pos + size + 2 {
            return None;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2; // 跳过块尾 CRLF
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::SecureRandom as _;

    /// 线格式验证：抓真实 ClientHello 字节，random 字段
    /// （record 头 5 + handshake 头 4 + legacy version 2
    /// 之后 32 字节）须等于 crafted 值；session_id 不得
    /// 等于 crafted（状态机没把 session_id 当 random）。
    #[tokio::test]
    async fn crafted_client_random_on_wire() {
        // QUIC 填充顺序模拟：fill(2) 后 fill(32) 注入。
        {
            let crafted = [0xA5u8; 32];
            let _guard = arm_client_random(crafted).await;
            let mut two = [0u8; 2];
            CRAFTED_RANDOM.fill(&mut two).unwrap();
            let mut buf = [0u8; 32];
            CRAFTED_RANDOM.fill(&mut buf).unwrap();
            assert_eq!(buf, crafted);
            assert!(client_random_consumed());
        }
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let mut filled = 0;
            while filled < 128 {
                let n = stream.read(&mut buf[filled..]).await.unwrap();
                if n == 0 {
                    break;
                }
                filled += n;
            }
            buf.truncate(filled);
            buf
        });
        let crafted: [u8; 32] = std::array::from_fn(|i| i as u8);
        let opts = TlsOptions {
            skip_cert_verify: true,
            alpn: vec![b"h2".to_vec()],
            client_random: Some(crafted),
            ..Default::default()
        };
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        // 服务端只抓包不握手，客户端必然失败；只看线字节。
        let _ = tls_wrap(tcp, "example.com", &opts).await;
        let hello = server.await.unwrap();
        assert_eq!(hello[0], 22, "TLS handshake record");
        assert_eq!(hello[5], 1, "ClientHello");
        assert_eq!(&hello[11..43], &crafted[..], "client_random");
        let sid_len = hello[43] as usize;
        assert_eq!(sid_len, 32);
        assert_ne!(&hello[44..76], &crafted[..], "session_id 独立随机");
    }

    #[test]
    fn tcp_alpn_defaults_and_explicit() {
        use crate::config::{NodeConfig, ProtocolKind};
        let mut cfg = NodeConfig {
            protocol: ProtocolKind::Trojan,
            host: "example.com".into(),
            port: 443,
            ..Default::default()
        };
        // 缺省指纹 Apple：h2,http/1.1。
        assert_eq!(
            tcp_alpn(&cfg, None, false).unwrap(),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        // WS/HTTPS：只报 http/1.1。
        assert_eq!(
            tcp_alpn(&cfg, None, true).unwrap(),
            vec![b"http/1.1".to_vec()]
        );
        // 必需 h2：只报 h2。
        assert_eq!(
            tcp_alpn(&cfg, Some("h2"), false).unwrap(),
            vec![b"h2".to_vec()]
        );
        // 指纹 none：不发 ALPN（必需协议除外）。
        cfg.client_fingerprint = "none".into();
        assert!(tcp_alpn(&cfg, None, false).unwrap().is_empty());
        assert_eq!(
            tcp_alpn(&cfg, Some("h2"), false).unwrap(),
            vec![b"h2".to_vec()]
        );
        // 显式 alpn 优先；缺必需值报错。
        cfg.alpn = vec!["custom".into()];
        assert_eq!(
            tcp_alpn(&cfg, None, false).unwrap(),
            vec![b"custom".to_vec()]
        );
        assert!(tcp_alpn(&cfg, Some("h2"), false).is_err());
    }

    /// 线格式：sni=off 时 ClientHello 不含 SNI 扩展
    /// （server_name 扩展类型 0x0000 不出现且校验名不
    /// 出现在包里）；Apple 指纹 sigalgs 不含 Ed25519
    /// （0x0807），none 时含。
    #[tokio::test]
    async fn sni_off_and_fingerprint_on_wire() {
        async fn capture_hello(opts: TlsOptions) -> Vec<u8> {
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) =
                    listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let mut filled = 0;
                loop {
                    match tokio::time::timeout(
                        Duration::from_millis(300),
                        stream.read(&mut buf[filled..]),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => {
                            filled += n;
                            if filled >= 5 {
                                let len = u16::from_be_bytes([
                                    buf[3], buf[4],
                                ]) as usize;
                                if filled >= 5 + len {
                                    break;
                                }
                            }
                        }
                        _ => break,
                    }
                }
                buf.truncate(filled);
                buf
            });
            let tcp =
                tokio::net::TcpStream::connect(addr).await.unwrap();
            let _ = tls_wrap(tcp, "verify-only.example", &opts).await;
            server.await.unwrap()
        }
        fn contains(haystack: &[u8], needle: &[u8]) -> bool {
            haystack
                .windows(needle.len())
                .any(|w| w == needle)
        }
        let base = TlsOptions {
            skip_cert_verify: true,
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            sni_off: true,
            fingerprint: crate::config::ClientFingerprint::Apple,
            apply_fingerprint: true,
            ..Default::default()
        };
        let hello = capture_hello(base.clone()).await;
        assert_eq!(hello[0], 22);
        assert!(
            !contains(&hello, b"verify-only.example"),
            "sni=off 不得发送校验名"
        );
        // Ed25519 声明口径（provider mapping 即
        // ClientHello signature_algorithms 内容）。
        use crate::config::ClientFingerprint as Fp;
        for fp in [Fp::Apple, Fp::Chromium] {
            assert!(!fingerprint_sig_algs(fp)
                .supported_schemes()
                .contains(&rustls::SignatureScheme::ED25519));
        }
        assert!(fingerprint_sig_algs(Fp::None)
            .supported_schemes()
            .contains(&rustls::SignatureScheme::ED25519));
        // 对照：sni 开启时校验名出现在 ClientHello。
        let mut sni_opts = base;
        sni_opts.sni_off = false;
        let hello = capture_hello(sni_opts).await;
        assert!(contains(&hello, b"verify-only.example"));
    }

    #[test]
    fn rustls_config_cached_and_shared() {
        let opts = TlsOptions {
            skip_cert_verify: true,
            alpn: vec![b"h2".to_vec()],
            ..Default::default()
        };
        let a = build_rustls_config(&opts);
        let b = build_rustls_config(&opts);
        assert!(
            Arc::ptr_eq(&a, &b),
            "同类 opts 应共享 ClientConfig（票据缓存随之共享）"
        );
        let other = TlsOptions {
            alpn: vec![b"http/1.1".to_vec()],
            ..opts.clone()
        };
        assert!(!Arc::ptr_eq(&a, &build_rustls_config(&other)));
        // crafted client_random 不走缓存。
        let crafted = TlsOptions {
            client_random: Some([7u8; 32]),
            ..opts.clone()
        };
        assert!(!Arc::ptr_eq(
            &build_rustls_config(&crafted),
            &build_rustls_config(&crafted)
        ));
    }
}
