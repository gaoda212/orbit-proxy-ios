//! Shadowsocks 客户端（Rust 迁移线 A）：
//! - SIP004 AEAD：aes-128-gcm / aes-192-gcm / aes-256-gcm /
//!   chacha20-ietf-poly1305 / xchacha20-ietf-poly1305。
//!   主密钥 EVP_BytesToKey(MD5)，每方向
//!   随机 salt（长度 = 密钥长度），子密钥
//!   HKDF-SHA1(主密钥, salt, info="ss-subkey")；TCP 分块
//!   [AEAD(2B 大端长度)][AEAD(payload)]，payload 上限 0x3FFF，
//!   nonce 为小端计数器逐次 seal/open 递增（12B，
//!   xchacha 为 24B、计数器占低 8 字节）；UDP 单包
//!   salt + AEAD(地址头 || payload)，nonce=0。
//! - SIP022（2022-blake3-aes-128-gcm / 2022-blake3-aes-256-gcm /
//!   2022-blake3-chacha20-poly1305）：PSK 为 base64 固定长度原始
//!   密钥，子密钥 BLAKE3 derive_key("shadowsocks 2022 session
//!   subkey", PSK || salt)；TCP 固定头 type/timestamp/变量头长度
//!   + 变量头 地址/padding，响应校验时间戳 ±30s 与请求 salt
//!   回显，chunk 上限 0xFFFF；UDP 会话化（session ID / packet
//!   ID、滑动窗口防重放，AES 方法 separate header 为 AES 单块
//!   加密，ChaCha 方法为随机 24B nonce + XChaCha20-Poly1305）。
//! - SIP023 多用户 iPSK（password 形如 "iPSK0:...:uPSK"）：
//!   TCP identity headers 与 UDP identity headers 均实现；
//!   ChaCha 方法 identity header 为 AES 块、规范不支持，配置
//!   出现明确报错。
//! - 旧流加密：aes-*-cfb / aes-*-ctr / chacha20 / chacha20-ietf /
//!   salsa20 / rc4-md5（IV 明文前缀 + 流加密，无完整性，仅兼容
//!   旧节点），TCP 与 UDP 均实现。
//! - SIP003 plugin（传输层包装）：simple-obfs http/tls
//!   （obfs-local / obfs / simple-obfs，opts obfs/obfs-host/
//!   obfs-uri）与 v2ray-plugin websocket（opts mode=websocket、
//!   tls、host、path、mux；服务端强制 Mux.Cool 帧，mux=0/1
//!   单会话，mux>1 多条连接共享一条 WS 多路复用，见
//!   MuxPool）；其余插件/模式
//!   明确报错。插件只包装 TCP：UDP 按 SIP003 tcp_only 语义
//!   直连节点端口（shadowsocks-rust 服务端同此行为）。
//!
//! 依赖取向：不新增 crate。Cargo.lock 无 blake3 / sha1 / md5，
//! 故 MD5、SHA1(+HMAC/HKDF)、BLAKE3（hash/derive_key）、AES
//! 单块、base64 解码均在本文件内按公开规范自研（线格式与
//! Core/Shadowsocks.swift、Shadowsocks2022.swift 一致），正确性
//! 由文件内单元测试的公开向量锁定。AEAD 本体用既有 aes-gcm /
//! chacha20poly1305 依赖。
//!
//! 已与真实 shadowsocks-rust ssserver（含 obfs-server /
//! v2ray-plugin 服务端）互通实测，见 docs/interop-testing.md；
//! 回环假服务器按上述线格式脚本化验证（见文件末 tests）。

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305, XNonce};
use bytes::{Buf, BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::chain::BoxStream;
use crate::config::NodeConfig;

const TAG_LEN: usize = 16;
/// SIP004 TCP payload 分块上限。
const AEAD_MAX_CHUNK: usize = 0x3FFF;
/// SIP022 TCP payload 分块上限。
const SS2022_MAX_CHUNK: usize = 0xFFFF;
/// 旧流加密单次写入分片上限（封顶单次加密缓冲）。
const LEGACY_MAX_CHUNK: usize = 16 * 1024;
/// SIP022 时间戳容忍偏差（秒，防重放）。
const TIMESTAMP_TOLERANCE_SECS: i64 = 30;
/// SIP022 padding 上限（规范 0..=900）。
const MAX_PADDING: usize = 900;

/// Shadowsocks 节点参数（集成层由节点配置填充）。
#[derive(Debug, Clone, Default)]
pub struct SsConfig {
    /// encrypt-method，如 "aes-256-gcm" / "2022-blake3-aes-128-gcm"。
    pub method: String,
    /// AEAD/旧流加密为口令原文；SS2022 为 base64 PSK（可为
    /// SIP023 冒号分隔的 iPSK 链）。
    pub password: String,
    /// SIP003 plugin 名（obfs-local / v2ray-plugin 等，
    /// 可带分号参数，见文件头）。
    pub plugin: String,
    /// plugin 选项（分号分隔 key=value，见文件头）。
    pub plugin_opts: String,
}

/// 明文层变换（SSR protocol 插件用）：pre_encrypt 在加密前
/// 变换明文流（首块含地址头），post_decrypt 在解密后逆变换；
/// udp_* 变换单个数据报明文（地址头+载荷）。set_key_iv 在
/// 首包构造时告知主密钥与发送 IV/salt（auth 类插件的
/// HMAC 键材料）；UDP 场景只告知主密钥（iv 为空）。
pub trait PlainTransform: Send {
    fn set_key_iv(&mut self, key: &[u8], iv: &[u8]);
    fn pre_encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String>;
    fn post_decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String>;
    fn udp_pre_encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        Ok(data.to_vec())
    }
    fn udp_post_decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        Ok(data.to_vec())
    }
    /// 单次 pre_encrypt 输入上限（变换后须能装入一个 AEAD 分块）。
    fn max_input_chunk(&self) -> usize {
        usize::MAX
    }
}

pub type BoxPlainTransform = Box<dyn PlainTransform>;

/// 建立经 ss 节点到 host:port 的 TCP 隧道流。
///
/// 经 `crate::chain::dial_tcp(cfg, &cfg.host, cfg.port)` 建连
/// （支持 underlying-proxy 前置链），写出 salt + 加密地址头
/// （SS2022 为 salt + identity headers + 固定/变量头，旧流
/// 加密为 IV + 加密地址头）后返回。ss 无握手确认：密码/方法
/// 错误要到首包解密失败或服务端断开时才在读方向暴露。
pub async fn connect_stream(
    cfg: &crate::config::NodeConfig,
    ss: &SsConfig,
    host: &str,
    port: u16,
) -> Result<crate::chain::BoxStream, String> {
    let prepared = prepare(ss)?;
    let plugin = parse_plugin(ss, &cfg.host)?;
    let address_header = encode_address(host, port)?;
    // mux>1 且无 underlying 前置：优先入多路复用池
    // （池自建 WS）；池满超限回退单会话直连。
    let mut pooled: Option<BoxStream> = None;
    if cfg.underlying.is_none() {
        if let Some(SsPlugin::V2rayWs {
            tls,
            host: ws_host,
            path,
            mux,
        }) = &plugin
        {
            if *mux > 1 {
                if let Some(stream) =
                    acquire_mux_session(cfg, *tls, ws_host, path, *mux)
                        .await?
                {
                    pooled = Some(Box::pin(stream));
                }
            }
        }
    }
    let inner = match pooled {
        Some(stream) => stream,
        None => {
            let raw =
                crate::chain::dial_tcp(cfg, &cfg.host, cfg.port)
                    .await?;
            match plugin {
                Some(plugin) => wrap_plugin(cfg, raw, plugin).await?,
                None => raw,
            }
        }
    };
    finish_connect(inner, &prepared, &address_header, None).await
}

/// 在已建好的传输流上建立 ss 隧道（SSR obfs 包装传输 +
/// protocol 明文变换用）。inner 须已连到节点服务器；
/// transform 为 None 即普通 ss 线格式。
pub async fn connect_stream_over(
    ss: &SsConfig,
    host: &str,
    port: u16,
    inner: BoxStream,
    transform: Option<BoxPlainTransform>,
) -> Result<BoxStream, String> {
    let prepared = prepare(ss)?;
    if transform.is_some() && matches!(prepared, Prepared::Ss2022 { .. }) {
        return Err(
            "SSR protocol 插件与 SS2022 方法不组合（SSR 线格式无 2022 头）"
                .into(),
        );
    }
    let address_header = encode_address(host, port)?;
    finish_connect(inner, &prepared, &address_header, transform).await
}

async fn finish_connect(
    mut inner: BoxStream,
    prepared: &Prepared,
    address_header: &[u8],
    mut transform: Option<BoxPlainTransform>,
) -> Result<BoxStream, String> {
    let (initial, encoder, decoder) = build_initial(
        prepared,
        address_header,
        transform.as_deref_mut(),
    )?;
    tokio::time::timeout(
        crate::tls_client::IO_TIMEOUT,
        inner.write_all(&initial),
    )
    .await
    .map_err(|_| "ss 首包发送超时".to_string())?
    .map_err(|e| format!("ss 首包发送失败：{e}"))?;
    Ok(Box::pin(SsStream::new(
        inner, encoder, decoder, transform,
    )))
}

/// 打开 ss UDP 中继会话（连到 cfg.host:cfg.port，域名经系统
/// 解析）。UDP 经 underlying-proxy 前置未实现，配置出现明确
/// 报错，不静默直连。
pub async fn open_udp(
    cfg: &NodeConfig,
    ss: &SsConfig,
) -> Result<SsUdp, String> {
    open_udp_transform(cfg, ss, None).await
}

/// 带明文变换的 ss UDP（SSR protocol 插件 UDP 形态）。
pub async fn open_udp_transform(
    cfg: &NodeConfig,
    ss: &SsConfig,
    mut transform: Option<BoxPlainTransform>,
) -> Result<SsUdp, String> {
    let prepared = prepare(ss)?;
    if transform.is_some() && matches!(prepared, Prepared::Ss2022 { .. }) {
        return Err(
            "SSR protocol 插件与 SS2022 方法不组合（SSR 线格式无 2022 头）"
                .into(),
        );
    }
    if let Some(transform) = transform.as_deref_mut() {
        let key = match &prepared {
            Prepared::Aead { master_key, .. } => master_key.clone(),
            Prepared::Legacy { key, .. } => key.clone(),
            Prepared::Ss2022 { .. } => Vec::new(),
        };
        transform.set_key_iv(&key, &[]);
    }
    // 插件只包装 TCP（SIP003 tcp_only）：UDP 直连节点端口，
    // 与 shadowsocks-rust 服务端行为一致；插件名/模式仍校验，
    // 未知插件明确报错不静默直连。
    let _ = parse_plugin(ss, &cfg.host)?;
    if cfg.underlying.is_some() {
        return Err(
            "ss UDP 经 underlying-proxy 前置未实现（需 UDP 中继面）；\
             请去掉 underlying-proxy 或改用 TCP"
                .into(),
        );
    }
    if cfg.host.is_empty() || cfg.port == 0 {
        return Err("ss 节点缺少 host/port".into());
    }
    // 多地址 + ip-version 过滤/排序（与 TCP 拨号共用
    // filter_sort 口径）：此前只取解析首个结果，忽略
    // ip-version 且首地址族不可用时无回退。逐个尝试
    // bind（族须匹配）+ connect，全部失败才报错并
    // 失效解析缓存。
    let addrs = crate::tls_client::filter_sort_socket_addrs(
        crate::dns_cache::lookup(&cfg.host, cfg.port).await?,
        &cfg.ip_version,
        None,
    );
    if addrs.is_empty() {
        return Err(format!(
            "ss 节点 {} 无符合 ip-version={} 的地址",
            cfg.host, cfg.ip_version
        ));
    }
    let mut last_err = String::new();
    let mut socket = None;
    for addr in &addrs {
        let bind: &str =
            if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        match tokio::net::UdpSocket::bind(bind).await {
            Ok(candidate) => match candidate.connect(addr).await {
                Ok(()) => {
                    socket = Some(candidate);
                    break;
                }
                Err(e) => {
                    last_err = format!("ss UDP 连接 {addr} 失败：{e}")
                }
            },
            Err(e) => {
                last_err = format!("ss UDP 本地绑定失败：{e}")
            }
        }
    }
    let socket = match socket {
        Some(socket) => socket,
        None => {
            crate::dns_cache::invalidate(&cfg.host, cfg.port);
            return Err(last_err);
        }
    };
    Ok(SsUdp {
        socket,
        inner: UdpInner::from_prepared(&prepared),
        transform: transform.map(std::sync::Mutex::new),
        addr_cache: std::sync::Mutex::new(None),
    })
}

/// ss UDP 会话：send_to 发一个数据报到目标，recv 收一个响应
/// 数据报并返回其源地址（host, port, payload）。SS2022 为
/// 会话化编解码（packet ID 递增、响应重放窗口校验）；AEAD /
/// 旧流加密为无状态单包编解码。解码校验失败（密码错误、
/// 时间戳超限、重放等）以 Err 返回，由调用方决定是否继续收。
pub struct SsUdp {
    socket: tokio::net::UdpSocket,
    inner: UdpInner,
    transform: Option<std::sync::Mutex<BoxPlainTransform>>,
    /// 最近目标的地址头缓存：UDP 会话目标通常固定，
    /// 免每包解析 IP/分配地址头。锁只在同步编码期间持有。
    addr_cache: std::sync::Mutex<Option<(String, u16, Vec<u8>)>>,
}

/// SS UDP 接收缓冲池：每包 vec![0u8; 65535] 分配并清零
/// 64KiB，且 legacy_pump 的 select 每轮重建 recv future
/// 并 poll，发送轮次也会白付这笔分配+memset。池化复用
/// 上限 8 个（512KiB 封顶），超限直接释放。
fn udp_recv_buf_take() -> Vec<u8> {
    udp_recv_pool()
        .lock()
        .ok()
        .and_then(|mut guard| guard.pop())
        .unwrap_or_else(|| vec![0u8; 65535])
}

fn udp_recv_buf_return(buf: Vec<u8>) {
    let pool = udp_recv_pool();
    if let Ok(mut guard) = pool.lock() {
        if guard.len() < 8 {
            guard.push(buf);
        }
    }
}

/// 接收缓冲守卫：drop 即归还池。legacy_pump 的 select
/// 在发送分支胜出时丢弃 recv future，缓冲若只是局部
/// 变量会随之释放、池被逐轮耗空；守卫保证取消路径
/// 同样归还。
struct UdpRecvBuf(Vec<u8>);

impl Drop for UdpRecvBuf {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            udp_recv_buf_return(std::mem::take(&mut self.0));
        }
    }
}

fn udp_recv_pool() -> &'static std::sync::Mutex<Vec<Vec<u8>>> {
    static POOL: std::sync::OnceLock<
        std::sync::Mutex<Vec<Vec<u8>>>,
    > = std::sync::OnceLock::new();
    POOL.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

impl SsUdp {
    pub async fn send_to(
        &self,
        host: &str,
        port: u16,
        data: &[u8],
    ) -> Result<(), String> {
        let packet = {
            let mut cache = self
                .addr_cache
                .lock()
                .map_err(|_| "ss UDP 地址缓存锁中毒".to_string())?;
            let hit = matches!(
                cache.as_ref(),
                Some((h, p, _)) if h == host && *p == port
            );
            if !hit {
                *cache = Some((
                    host.to_string(),
                    port,
                    encode_address(host, port)?,
                ));
            }
            let header = &cache.as_ref().unwrap().2;
            self.inner.encode(header, data, self.transform.as_ref())?
        };
        let sent = self
            .socket
            .send(&packet)
            .await
            .map_err(|e| format!("ss UDP 发送失败：{e}"))?;
        if sent != packet.len() {
            return Err(format!(
                "ss UDP 发送不完整：{sent}/{} 字节",
                packet.len()
            ));
        }
        Ok(())
    }

    pub async fn recv(&self) -> Result<(String, u16, Vec<u8>), String> {
        let mut buf = UdpRecvBuf(udp_recv_buf_take());
        match self.socket.recv(&mut buf.0).await {
            Ok(n) => {
                self.inner.decode(&buf.0[..n], self.transform.as_ref())
            }
            Err(e) => Err(format!("ss UDP 接收失败：{e}")),
        }
    }
}

// MARK: - 方法与配置准备

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherKind {
    Aes128,
    Aes192,
    Aes256,
    ChaCha,
    /// SIP004 xchacha20-ietf-poly1305（24B nonce）。
    XChaCha,
}

#[derive(Debug, Clone, Copy)]
struct Method {
    key_len: usize,
    cipher: CipherKind,
    is2022: bool,
}

fn parse_method(raw: &str) -> Option<Method> {
    let m = |key_len, cipher, is2022| {
        Some(Method {
            key_len,
            cipher,
            is2022,
        })
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "aes-128-gcm" => m(16, CipherKind::Aes128, false),
        "aes-192-gcm" => m(24, CipherKind::Aes192, false),
        "aes-256-gcm" => m(32, CipherKind::Aes256, false),
        "chacha20-ietf-poly1305" | "chacha20-poly1305" => {
            m(32, CipherKind::ChaCha, false)
        }
        "xchacha20-ietf-poly1305" | "xchacha20-poly1305" => {
            m(32, CipherKind::XChaCha, false)
        }
        "2022-blake3-aes-128-gcm" => {
            m(16, CipherKind::Aes128, true)
        }
        "2022-blake3-aes-256-gcm" => {
            m(32, CipherKind::Aes256, true)
        }
        "2022-blake3-chacha20-poly1305"
        | "2022-blake3-chacha20-ietf-poly1305" => {
            m(32, CipherKind::ChaCha, true)
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LegacyKind {
    /// SSR encrypt-method=none：无外层加密（key=
    /// EVP_BytesToKey(password,16)、IV 长 0，与 SSR
    /// 服务端 server_info.key 同口径），隐藏/认证全靠
    /// protocol 插件（如
    /// auth_chain_* 的 RC4 内层）。普通 ss 节点写 none
    /// 同样按此线格式（与 SSR 服务端一致），不冒充加密。
    None,
    AesCfb,
    AesCtr,
    ChaCha20,
    ChaCha20Ietf,
    Salsa20,
    Rc4Md5,
}

#[derive(Debug, Clone, Copy)]
struct LegacySpec {
    kind: LegacyKind,
    key_len: usize,
    iv_len: usize,
}

fn parse_legacy(raw: &str) -> Option<LegacySpec> {
    let s = |kind, key_len, iv_len| {
        Some(LegacySpec {
            kind,
            key_len,
            iv_len,
        })
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "aes-128-cfb" => s(LegacyKind::AesCfb, 16, 16),
        "aes-192-cfb" => s(LegacyKind::AesCfb, 24, 16),
        "aes-256-cfb" => s(LegacyKind::AesCfb, 32, 16),
        "aes-128-ctr" => s(LegacyKind::AesCtr, 16, 16),
        "aes-192-ctr" => s(LegacyKind::AesCtr, 24, 16),
        "aes-256-ctr" => s(LegacyKind::AesCtr, 32, 16),
        "chacha20" => s(LegacyKind::ChaCha20, 32, 8),
        "chacha20-ietf" => {
            s(LegacyKind::ChaCha20Ietf, 32, 12)
        }
        "salsa20" => s(LegacyKind::Salsa20, 32, 8),
        "rc4-md5" => s(LegacyKind::Rc4Md5, 16, 16),
        "none" => s(LegacyKind::None, 16, 0),
        _ => None,
    }
}

/// SSR obfs 层 HMAC 键材料（服务端 server_info.key 同
/// 口径）：旧流（含 none，key_len=16）/AEAD 均为
/// EVP_BytesToKey 派生主密钥。tls1.2_ticket_auth 握手
/// 在加密层之外、首包前就需要它，故单独暴露。
pub(crate) fn ssr_server_key(
    method: &str,
    password: &str,
) -> Result<Vec<u8>, String> {
    if let Some(spec) = parse_legacy(method) {
        return Ok(evp_bytes_to_key(password.as_bytes(), spec.key_len));
    }
    let parsed = parse_method(method).ok_or_else(|| {
        format!("ssr encrypt-method 不支持：{}", method.trim())
    })?;
    if parsed.is2022 {
        return Err(
            "SSR 不支持 SS2022 方法（SSR 线格式无 2022 头）".into(),
        );
    }
    Ok(evp_bytes_to_key(password.as_bytes(), parsed.key_len))
}

/// 校验配置并派生密钥材料（建连前完成，配置错误不发包）。
enum Prepared {
    Aead {
        method: Method,
        master_key: Vec<u8>,
    },
    Ss2022 {
        method: Method,
        /// SIP023 PSK 链，末段为 uPSK；单段即普通 PSK。
        chain: Vec<Vec<u8>>,
    },
    Legacy {
        spec: LegacySpec,
        key: Vec<u8>,
    },
}

fn prepare(ss: &SsConfig) -> Result<Prepared, String> {
    if ss.method.trim().is_empty() {
        return Err("ss 节点缺少 encrypt-method".into());
    }
    if ss.password.is_empty() {
        return Err("ss 节点缺少 password".into());
    }
    if let Some(spec) = parse_legacy(&ss.method) {
        let key = evp_bytes_to_key(ss.password.as_bytes(), spec.key_len);
        return Ok(Prepared::Legacy { spec, key });
    }
    let method = parse_method(&ss.method).ok_or_else(|| {
        format!(
            "ss encrypt-method 不支持：{}（支持 aes-128/192/256-gcm、\
             chacha20-ietf-poly1305、xchacha20-ietf-poly1305、\
             2022-blake3-aes-128/256-gcm、\
             2022-blake3-chacha20-poly1305、旧流加密 aes-*-cfb/ctr、\
             chacha20、chacha20-ietf、salsa20、rc4-md5、none）",
            ss.method.trim()
        )
    })?;
    if method.is2022 {
        let chain = parse_psk_chain(&ss.password, method.key_len)?;
        if chain.len() > 1 && method.cipher == CipherKind::ChaCha {
            return Err(
                "ss 2022 ChaCha 方法不支持多用户 iPSK（SIP023 identity \
                 header 为 AES 块）"
                    .into(),
            );
        }
        Ok(Prepared::Ss2022 { method, chain })
    } else {
        let master_key =
            evp_bytes_to_key(ss.password.as_bytes(), method.key_len);
        Ok(Prepared::Aead { method, master_key })
    }
}

/// SIP023 PSK 链：冒号分隔 "iPSK0:...:uPSK"，每段 base64 且
/// 恰 key_len 字节，最多 8 段。
fn parse_psk_chain(
    raw: &str,
    key_len: usize,
) -> Result<Vec<Vec<u8>>, String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.is_empty() || parts.len() > 8 {
        return Err("ss 2022 PSK 链段数非法（SIP023 最多 8 段）".into());
    }
    parts
        .iter()
        .map(|part| {
            let decoded = base64_decode(part.trim()).map_err(|_| {
                format!(
                    "ss 2022 PSK 不是合法 base64（须为 {key_len} 字节\
                     密钥的 base64 编码）"
                )
            })?;
            if decoded.len() != key_len {
                return Err(format!(
                    "ss 2022 PSK 长度应为 {key_len} 字节，实际解码 \
                     {} 字节",
                    decoded.len()
                ));
            }
            Ok(decoded)
        })
        .collect()
}

// MARK: - 地址头（SOCKS 风格 ATYP）

/// 编码 ATYP + 地址 + 端口（大端）：IPv4=0x01、域名=0x03、
/// IPv6=0x04。host 可带方括号（IPv6 字面量）。
fn encode_address(host: &str, port: u16) -> Result<Vec<u8>, String> {
    let h = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let mut out = Vec::new();
    if let Ok(ip) = h.parse::<Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = h.parse::<Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let bytes = h.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(format!("ss 目标主机名无效：{host}"));
        }
        out.push(0x03);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// 解码地址头，返回 (host, port, 消耗字节数)。
fn decode_address(data: &[u8]) -> Result<(String, u16, usize), String> {
    let atyp = *data
        .first()
        .ok_or_else(|| "ss 地址头为空".to_string())?;
    let (host, addr_len) = match atyp {
        0x01 => {
            if data.len() < 1 + 4 + 2 {
                return Err("ss 地址头截断（IPv4）".into());
            }
            (
                Ipv4Addr::new(data[1], data[2], data[3], data[4])
                    .to_string(),
                4,
            )
        }
        0x04 => {
            if data.len() < 1 + 16 + 2 {
                return Err("ss 地址头截断（IPv6）".into());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[1..17]);
            (Ipv6Addr::from(octets).to_string(), 16)
        }
        0x03 => {
            if data.len() < 2 {
                return Err("ss 地址头截断（域名长度）".into());
            }
            let len = data[1] as usize;
            if len == 0 || data.len() < 2 + len + 2 {
                return Err("ss 地址头截断（域名）".into());
            }
            let host = std::str::from_utf8(&data[2..2 + len])
                .map_err(|_| "ss 地址头域名非 UTF-8".to_string())?
                .to_string();
            return Ok((
                host,
                u16::from_be_bytes([data[2 + len], data[3 + len]]),
                2 + len + 2,
            ));
        }
        other => {
            return Err(format!("ss 地址头 ATYP 未知：{other}"));
        }
    };
    let port_at = 1 + addr_len;
    Ok((
        host,
        u16::from_be_bytes([data[port_at], data[port_at + 1]]),
        port_at + 2,
    ))
}

// MARK: - 自研密码原语（MD5 / SHA1 / HKDF / BLAKE3 / AES 单块 / base64）
//
// Cargo.lock 无 md5 / sha1 / blake3 crate 且不新增依赖，故按
// 公开规范（RFC 1321 / RFC 3174 / RFC 5869 / BLAKE3 论文 /
// FIPS 197）独立实现。仅供本模块协议派生使用。

/// MD5（RFC 1321）。
pub(crate) fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0): (u32, u32, u32, u32) =
        (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let sum = a
                .wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// EVP_BytesToKey（无 salt、迭代 1 次）：D_i = MD5(D_{i-1} ||
/// password)，拼接截断到 key_len。
pub(crate) fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut derived = Vec::with_capacity(key_len + 16);
    let mut previous: Vec<u8> = Vec::new();
    while derived.len() < key_len {
        let mut input = previous.clone();
        input.extend_from_slice(password);
        previous = md5(&input).to_vec();
        derived.extend_from_slice(&previous);
    }
    derived.truncate(key_len);
    derived
}

/// SHA1（RFC 3174）。
pub(crate) fn sha1(input: &[u8]) -> [u8; 20] {
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut h: [u32; 5] = [
        0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0,
    ];
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16])
                .rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) =
            (h[0], h[1], h[2], h[3], h[4]);
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for i in 0..5 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// HMAC-SHA1（RFC 2104，分组长度 64 字节）。
pub(crate) fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..20].copy_from_slice(&sha1(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(message);
    let inner_hash = sha1(&inner);
    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

/// HMAC-MD5（RFC 2104，分组长度 64 字节；SSR auth_aes128_md5 用）。
pub(crate) fn hmac_md5(key: &[u8], message: &[u8]) -> [u8; 16] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..16].copy_from_slice(&md5(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(message);
    let inner_hash = md5(&inner);
    let mut outer = Vec::with_capacity(64 + 16);
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    md5(&outer)
}

/// CRC-32/ISO-HDLC（SSR auth_sha1_v4 头校验用）。
pub(crate) fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Adler-32（RFC 1950；SSR auth_sha1_v4 包校验用）。
pub(crate) fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// 标准 base64 编码（带 padding；SSR auth 密钥材料用）。
pub(crate) fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.len();
        let mut value = 0u32;
        for i in 0..3 {
            value = (value << 8) | *chunk.get(i).unwrap_or(&0) as u32;
        }
        out.push(TABLE[(value >> 18) as usize & 63] as char);
        out.push(TABLE[(value >> 12) as usize & 63] as char);
        out.push(if n > 1 {
            TABLE[(value >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if n > 2 {
            TABLE[value as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// SIP004 子密钥 = HKDF-SHA1(主密钥, salt, info="ss-subkey")。
fn hkdf_sha1_subkey(master_key: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    // Extract：PRK = HMAC-SHA1(salt, 主密钥)
    let prk = hmac_sha1(salt, master_key);
    // Expand：T(i) = HMAC-SHA1(PRK, T(i-1) || info || i)
    let mut output = Vec::with_capacity(key_len + 20);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while output.len() < key_len {
        let mut input = previous.clone();
        input.extend_from_slice(b"ss-subkey");
        input.push(counter);
        previous = hmac_sha1(&prk, &input).to_vec();
        output.extend_from_slice(&previous);
        counter += 1;
    }
    output.truncate(key_len);
    output
}

// MARK: BLAKE3（hash / derive_key 模式，keyed 模式不需要）

mod blake3 {
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ];
    const MSG_PERMUTATION: [usize; 16] =
        [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    const CHUNK_START: u32 = 1;
    const CHUNK_END: u32 = 2;
    const PARENT: u32 = 4;
    const ROOT: u32 = 8;
    const DERIVE_KEY_CONTEXT: u32 = 32;
    const DERIVE_KEY_MATERIAL: u32 = 64;

    /// 普通哈希，输出 out_len 字节（XOF）。
    pub fn hash(input: &[u8], out_len: usize) -> Vec<u8> {
        output(input, IV, 0).root_bytes(out_len)
    }

    /// derive_key 模式：先以 DERIVE_KEY_CONTEXT 哈希 context
    /// 字符串得到 context key，再以 DERIVE_KEY_MATERIAL 哈希
    /// key material。context 须为硬编码应用专属字符串。
    pub fn derive_key(
        context: &str,
        key_material: &[u8],
        out_len: usize,
    ) -> Vec<u8> {
        let context_key =
            output(context.as_bytes(), IV, DERIVE_KEY_CONTEXT)
                .root_bytes(32);
        let mut key_words = [0u32; 8];
        for i in 0..8 {
            key_words[i] = u32::from_le_bytes([
                context_key[i * 4],
                context_key[i * 4 + 1],
                context_key[i * 4 + 2],
                context_key[i * 4 + 3],
            ]);
        }
        output(key_material, key_words, DERIVE_KEY_MATERIAL)
            .root_bytes(out_len)
    }

    /// 一个节点的输出对象：压缩函数输入参数打包，chaining
    /// value 与 root 输出都由它推导。
    struct Output {
        input_cv: [u32; 8],
        block: [u8; 64],
        counter: u64,
        block_len: u32,
        flags: u32,
    }

    impl Output {
        fn chaining_value(&self) -> [u32; 8] {
            let words = compress(
                &self.input_cv,
                &self.block,
                self.counter,
                self.block_len,
                self.flags,
            );
            let mut cv = [0u32; 8];
            cv.copy_from_slice(&words[..8]);
            cv
        }

        fn root_bytes(&self, out_len: usize) -> Vec<u8> {
            let mut out = Vec::with_capacity(out_len + 64);
            let mut output_counter: u64 = 0;
            while out.len() < out_len {
                let words = compress(
                    &self.input_cv,
                    &self.block,
                    output_counter,
                    self.block_len,
                    self.flags | ROOT,
                );
                for word in words {
                    out.extend_from_slice(&word.to_le_bytes());
                }
                output_counter += 1;
            }
            out.truncate(out_len);
            out
        }
    }

    /// 整棵树的根输出对象：输入按 1024 字节 chunk 切分，左到
    /// 右合并（非末尾 chunk 的 CV 入栈，栈深由已合并 chunk
    /// 总数的二进制尾随零决定，官方增量合并规则）。
    fn output(input: &[u8], key_words: [u32; 8], flags: u32) -> Output {
        let chunks: Vec<&[u8]> = if input.is_empty() {
            vec![&[]]
        } else {
            input.chunks(1024).collect()
        };
        let mut stack: Vec<[u32; 8]> = Vec::new();
        for (index, chunk) in chunks.iter().enumerate() {
            let chunk_output =
                chunk_output(chunk, index as u64, key_words, flags);
            if index == chunks.len() - 1 {
                let mut result = chunk_output;
                while let Some(left) = stack.pop() {
                    result = parent_output(
                        &left,
                        &result.chaining_value(),
                        key_words,
                        flags,
                    );
                }
                return result;
            }
            let mut cv = chunk_output.chaining_value();
            let mut total_chunks = index + 1;
            while total_chunks & 1 == 0 {
                let left = stack.pop().expect("blake3 stack");
                cv = parent_output(&left, &cv, key_words, flags)
                    .chaining_value();
                total_chunks >>= 1;
            }
            stack.push(cv);
        }
        unreachable!("chunks 非空")
    }

    fn chunk_output(
        chunk: &[u8],
        counter: u64,
        key_words: [u32; 8],
        flags: u32,
    ) -> Output {
        let blocks: Vec<&[u8]> = if chunk.is_empty() {
            vec![&[]]
        } else {
            chunk.chunks(64).collect()
        };
        let mut cv = key_words;
        for (index, block) in blocks.iter().enumerate() {
            let mut block_flags = flags;
            if index == 0 {
                block_flags |= CHUNK_START;
            }
            let mut padded = [0u8; 64];
            padded[..block.len()].copy_from_slice(block);
            if index == blocks.len() - 1 {
                return Output {
                    input_cv: cv,
                    block: padded,
                    counter,
                    block_len: block.len() as u32,
                    flags: block_flags | CHUNK_END,
                };
            }
            let words =
                compress(&cv, &padded, counter, 64, block_flags);
            cv.copy_from_slice(&words[..8]);
        }
        unreachable!("blocks 非空")
    }

    fn parent_output(
        left_cv: &[u32; 8],
        right_cv: &[u32; 8],
        key_words: [u32; 8],
        flags: u32,
    ) -> Output {
        let mut block = [0u8; 64];
        for (i, word) in left_cv.iter().chain(right_cv.iter()).enumerate()
        {
            block[i * 4..i * 4 + 4]
                .copy_from_slice(&word.to_le_bytes());
        }
        Output {
            input_cv: key_words,
            block,
            counter: 0,
            block_len: 64,
            flags: flags | PARENT,
        }
    }

    /// 压缩函数：7 轮 G 函数，消息字每轮按固定置换重排。
    fn compress(
        cv: &[u32; 8],
        block: &[u8; 64],
        counter: u64,
        block_len: u32,
        flags: u32,
    ) -> [u32; 16] {
        let mut message = [0u32; 16];
        for i in 0..16 {
            message[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let mut state: [u32; 16] = [
            cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
            IV[0], IV[1], IV[2], IV[3],
            counter as u32,
            (counter >> 32) as u32,
            block_len,
            flags,
        ];
        for _ in 0..7 {
            g(&mut state, 0, 4, 8, 12, message[0], message[1]);
            g(&mut state, 1, 5, 9, 13, message[2], message[3]);
            g(&mut state, 2, 6, 10, 14, message[4], message[5]);
            g(&mut state, 3, 7, 11, 15, message[6], message[7]);
            g(&mut state, 0, 5, 10, 15, message[8], message[9]);
            g(&mut state, 1, 6, 11, 12, message[10], message[11]);
            g(&mut state, 2, 7, 8, 13, message[12], message[13]);
            g(&mut state, 3, 4, 9, 14, message[14], message[15]);
            let mut permuted = [0u32; 16];
            for i in 0..16 {
                permuted[i] = message[MSG_PERMUTATION[i]];
            }
            message = permuted;
        }
        let mut out = [0u32; 16];
        for i in 0..8 {
            out[i] = state[i] ^ state[i + 8];
            out[i + 8] = state[i + 8] ^ cv[i];
        }
        out
    }

    fn g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize,
         x: u32, y: u32) {
        s[a] = s[a].wrapping_add(s[b]).wrapping_add(x);
        s[d] = (s[d] ^ s[a]).rotate_right(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_right(12);
        s[a] = s[a].wrapping_add(s[b]).wrapping_add(y);
        s[d] = (s[d] ^ s[a]).rotate_right(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_right(7);
    }
}

/// SIP022 会话子密钥：BLAKE3 derive_key，输出截取 key_len。
fn ss2022_session_subkey(
    psk: &[u8],
    salt: &[u8],
    key_len: usize,
) -> Vec<u8> {
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    blake3::derive_key(
        "shadowsocks 2022 session subkey",
        &material,
        key_len,
    )
}

// MARK: AES 单块（FIPS 197，ECB 语义）
//
// 仅供协议规定的单块场景（SS2022 UDP separate header、
// SIP023 identity header、旧流加密 CFB/CTR keystream）。
// S-box 由 GF(2^8) 求逆 + 仿射变换在编译期生成。

const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result: u8 = 0;
    while b != 0 {
        if b & 1 != 0 {
            result ^= a;
        }
        a = if a & 0x80 != 0 { (a << 1) ^ 0x1B } else { a << 1 };
        b >>= 1;
    }
    result
}

const fn gf_inverse(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut result: u8 = 1;
    let mut base = a;
    let mut exponent: u32 = 254;
    while exponent != 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    result
}

const AES_SBOX: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let inv = gf_inverse(i as u8);
        let mut s = inv;
        let mut rot = 1u32;
        while rot <= 4 {
            s ^= (inv << rot) | (inv >> (8 - rot));
            rot += 1;
        }
        table[i] = s ^ 0x63;
        i += 1;
    }
    table
};

const AES_INV_SBOX: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        table[AES_SBOX[i] as usize] = i as u8;
        i += 1;
    }
    table
};

fn aes_expand_key(key: &[u8]) -> (Vec<[u8; 4]>, usize) {
    debug_assert!(matches!(key.len(), 16 | 24 | 32));
    let nk = key.len() / 4;
    let rounds = nk + 6;
    let mut words: Vec<[u8; 4]> = (0..nk)
        .map(|i| [key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]])
        .collect();
    let mut rcon: u8 = 1;
    for i in nk..(4 * (rounds + 1)) {
        let mut temp = words[i - 1];
        if i % nk == 0 {
            temp = [
                AES_SBOX[temp[1] as usize] ^ rcon,
                AES_SBOX[temp[2] as usize],
                AES_SBOX[temp[3] as usize],
                AES_SBOX[temp[0] as usize],
            ];
            rcon = gf_mul(rcon, 2);
        } else if nk > 6 && i % nk == 4 {
            temp = temp.map(|b| AES_SBOX[b as usize]);
        }
        let prev = words[i - nk];
        words.push([
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ]);
    }
    (words, rounds)
}

fn aes_add_round_key(
    state: &mut [u8; 16],
    round_keys: &[[u8; 4]],
    round: usize,
) {
    for column in 0..4 {
        for row in 0..4 {
            state[row + 4 * column] ^=
                round_keys[round * 4 + column][row];
        }
    }
}

fn aes_shift_rows(state: &mut [u8; 16], inverse: bool) {
    let old = *state;
    for row in 0..4 {
        for column in 0..4 {
            let source = if inverse {
                (column + 4 - row) % 4
            } else {
                (column + row) % 4
            };
            state[row + 4 * column] = old[row + 4 * source];
        }
    }
}

fn aes_mix_columns(state: &mut [u8; 16], inverse: bool) {
    for column in 0..4 {
        let a = [
            state[4 * column],
            state[1 + 4 * column],
            state[2 + 4 * column],
            state[3 + 4 * column],
        ];
        let mixed = if inverse {
            [
                gf_mul(a[0], 14) ^ gf_mul(a[1], 11)
                    ^ gf_mul(a[2], 13) ^ gf_mul(a[3], 9),
                gf_mul(a[0], 9) ^ gf_mul(a[1], 14)
                    ^ gf_mul(a[2], 11) ^ gf_mul(a[3], 13),
                gf_mul(a[0], 13) ^ gf_mul(a[1], 9)
                    ^ gf_mul(a[2], 14) ^ gf_mul(a[3], 11),
                gf_mul(a[0], 11) ^ gf_mul(a[1], 13)
                    ^ gf_mul(a[2], 9) ^ gf_mul(a[3], 14),
            ]
        } else {
            [
                gf_mul(a[0], 2) ^ gf_mul(a[1], 3) ^ a[2] ^ a[3],
                a[0] ^ gf_mul(a[1], 2) ^ gf_mul(a[2], 3) ^ a[3],
                a[0] ^ a[1] ^ gf_mul(a[2], 2) ^ gf_mul(a[3], 3),
                gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ gf_mul(a[3], 2),
            ]
        };
        for row in 0..4 {
            state[row + 4 * column] = mixed[row];
        }
    }
}

/// AES-128/192/256 加密一个 16 字节块（state 列主序）。
pub(crate) fn aes_block_encrypt(key: &[u8], block: &[u8; 16]) -> [u8; 16] {
    let (round_keys, rounds) = aes_expand_key(key);
    let mut state = *block;
    aes_add_round_key(&mut state, &round_keys, 0);
    for round in 1..rounds {
        for byte in state.iter_mut() {
            *byte = AES_SBOX[*byte as usize];
        }
        aes_shift_rows(&mut state, false);
        aes_mix_columns(&mut state, false);
        aes_add_round_key(&mut state, &round_keys, round);
    }
    for byte in state.iter_mut() {
        *byte = AES_SBOX[*byte as usize];
    }
    aes_shift_rows(&mut state, false);
    aes_add_round_key(&mut state, &round_keys, rounds);
    state
}

/// AES-128/192/256 解密一个 16 字节块。
fn aes_block_decrypt(key: &[u8], block: &[u8; 16]) -> [u8; 16] {
    let (round_keys, rounds) = aes_expand_key(key);
    let mut state = *block;
    aes_add_round_key(&mut state, &round_keys, rounds);
    for round in (1..rounds).rev() {
        aes_shift_rows(&mut state, true);
        for byte in state.iter_mut() {
            *byte = AES_INV_SBOX[*byte as usize];
        }
        aes_add_round_key(&mut state, &round_keys, round);
        aes_mix_columns(&mut state, true);
    }
    aes_shift_rows(&mut state, true);
    for byte in state.iter_mut() {
        *byte = AES_INV_SBOX[*byte as usize];
    }
    aes_add_round_key(&mut state, &round_keys, 0);
    state
}

/// base64 解码：标准与 URL-safe 字母表均可，padding 可省略；
/// 长度 % 4 == 1 或含非法字符报错。
fn base64_decode(raw: &str) -> Result<Vec<u8>, String> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some((byte - b'A') as u32),
            b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
            b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = raw.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'=' {
        end -= 1;
    }
    if bytes.len() - end > 2 || end % 4 == 1 {
        return Err("base64 长度非法".into());
    }
    let mut out = Vec::with_capacity(end * 3 / 4 + 3);
    let mut acc: u32 = 0;
    let mut acc_bits: u32 = 0;
    for &byte in &bytes[..end] {
        let v = value(byte).ok_or("base64 含非法字符")?;
        acc = (acc << 6) | v;
        acc_bits += 6;
        if acc_bits >= 8 {
            acc_bits -= 8;
            out.push((acc >> acc_bits) as u8);
        }
    }
    Ok(out)
}

// MARK: - AEAD 原语

/// nonce：12 字节小端计数器（低 8 字节为计数器，其余为 0）。
fn nonce_bytes(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// AEAD seal，返回 ciphertext || tag（16 字节），无 AAD。
fn aead_seal(
    cipher: CipherKind,
    key: &[u8],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let payload = Payload {
        msg: plaintext,
        aad: &[],
    };
    let result = match cipher {
        CipherKind::Aes128 => Aes128Gcm::new_from_slice(key)
            .map_err(|e| e.to_string())?
            .encrypt(nonce.into(), payload),
        // aes-gcm crate 只导出 128/256 别名，192 走自研
        // AES-GCM（GHASH + CTR，见 aes_gcm_manual）。
        CipherKind::Aes192 => {
            return Ok(aes_gcm_seal_manual(key, nonce, plaintext))
        }
        CipherKind::Aes256 => Aes256Gcm::new_from_slice(key)
            .map_err(|e| e.to_string())?
            .encrypt(nonce.into(), payload),
        CipherKind::ChaCha => ChaCha20Poly1305::new_from_slice(key)
            .map_err(|e| e.to_string())?
            .encrypt(nonce.into(), payload),
        CipherKind::XChaCha => {
            // 24B nonce：12B 计数器 nonce 占低位、其余
            // 补零（计数器在低 8 字节小端，见 nonce_bytes）。
            let mut xnonce = [0u8; 24];
            xnonce[..12].copy_from_slice(nonce);
            return xchacha_seal(key, &xnonce, plaintext);
        }
    };
    result.map_err(|_| "ss AEAD 加密失败".to_string())
}

/// AEAD open（ciphertext || tag），tag 校验失败报错。
fn aead_open(
    cipher: CipherKind,
    key: &[u8],
    nonce: &[u8; 12],
    sealed: &[u8],
    what: &str,
) -> Result<Vec<u8>, String> {
    if sealed.len() < TAG_LEN {
        return Err(format!("ss {what}过短"));
    }
    let payload = Payload {
        msg: sealed,
        aad: &[],
    };
    let result = match cipher {
        CipherKind::Aes128 => Aes128Gcm::new_from_slice(key)
            .map_err(|e| e.to_string())?
            .decrypt(nonce.into(), payload),
        CipherKind::Aes192 => {
            return aes_gcm_open_manual(key, nonce, sealed, what)
        }
        CipherKind::Aes256 => Aes256Gcm::new_from_slice(key)
            .map_err(|e| e.to_string())?
            .decrypt(nonce.into(), payload),
        CipherKind::ChaCha => ChaCha20Poly1305::new_from_slice(key)
            .map_err(|e| e.to_string())?
            .decrypt(nonce.into(), payload),
        CipherKind::XChaCha => {
            let mut xnonce = [0u8; 24];
            xnonce[..12].copy_from_slice(nonce);
            return xchacha_open(key, &xnonce, sealed).map_err(|_| {
                format!(
                    "ss {what}解密校验失败（密码或 encrypt-method 可能不正确）"
                )
            });
        }
    };
    result.map_err(|_| {
        format!("ss {what}解密校验失败（密码或 encrypt-method 可能不正确）")
    })
}

/// AEAD 原地 seal：buf 明文就地变密文，返回 tag。
/// TCP 分块热路径用，免 aead_seal 的整块分配+拷贝。
fn aead_seal_in_place(
    cipher: CipherKind,
    key: &[u8],
    nonce: &[u8; 12],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], String> {
    let tag = match cipher {
        CipherKind::Aes128 => Aes128Gcm::new_from_slice(key)
            .map_err(|e| e.to_string())?
            .encrypt_in_place_detached(nonce.into(), &[], buf),
        CipherKind::Aes256 => Aes256Gcm::new_from_slice(key)
            .map_err(|e| e.to_string())?
            .encrypt_in_place_detached(nonce.into(), &[], buf),
        CipherKind::ChaCha => ChaCha20Poly1305::new_from_slice(key)
            .map_err(|e| e.to_string())?
            .encrypt_in_place_detached(nonce.into(), &[], buf),
        CipherKind::Aes192 => {
            aes_gcm_ctr_in_place(key, nonce, buf);
            return Ok(aes_gcm_tag(key, nonce, buf));
        }
        CipherKind::XChaCha => {
            let mut xnonce = [0u8; 24];
            xnonce[..12].copy_from_slice(nonce);
            XChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| e.to_string())?
                .encrypt_in_place_detached(
                    XNonce::from_slice(&xnonce),
                    &[],
                    buf,
                )
        }
    }
    .map_err(|_| "ss AEAD 加密失败".to_string())?;
    Ok(tag.as_slice().try_into().expect("AEAD tag 16 字节"))
}

/// AEAD 原地 open：buf 密文（不含 tag）就地变明文。
/// tag 校验失败报错；失败时 buf 内容未定义（会话随即
/// 以错误终止，不再使用）。
fn aead_open_in_place(
    cipher: CipherKind,
    key: &[u8],
    nonce: &[u8; 12],
    buf: &mut [u8],
    tag: &[u8],
    what: &str,
) -> Result<(), String> {
    if tag.len() != TAG_LEN {
        return Err(format!("ss {what}过短"));
    }
    let result = match cipher {
        CipherKind::Aes128 => Aes128Gcm::new_from_slice(key)
            .map_err(|e| e.to_string())?
            .decrypt_in_place_detached(
                nonce.into(),
                &[],
                buf,
                aes_gcm::aead::Tag::<Aes128Gcm>::from_slice(tag),
            ),
        CipherKind::Aes256 => Aes256Gcm::new_from_slice(key)
            .map_err(|e| e.to_string())?
            .decrypt_in_place_detached(
                nonce.into(),
                &[],
                buf,
                aes_gcm::aead::Tag::<Aes256Gcm>::from_slice(tag),
            ),
        CipherKind::ChaCha => ChaCha20Poly1305::new_from_slice(key)
            .map_err(|e| e.to_string())?
            .decrypt_in_place_detached(
                nonce.into(),
                &[],
                buf,
                aes_gcm::aead::Tag::<ChaCha20Poly1305>::from_slice(tag),
            ),
        CipherKind::Aes192 => {
            let expected = aes_gcm_tag(key, nonce, buf);
            let mut diff = 0u8;
            for i in 0..TAG_LEN {
                diff |= expected[i] ^ tag[i];
            }
            if diff != 0 {
                return Err(format!(
                    "ss {what}解密校验失败（密码或 encrypt-method 可能不正确）"
                ));
            }
            aes_gcm_ctr_in_place(key, nonce, buf);
            return Ok(());
        }
        CipherKind::XChaCha => {
            let mut xnonce = [0u8; 24];
            xnonce[..12].copy_from_slice(nonce);
            XChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| e.to_string())?
                .decrypt_in_place_detached(
                    XNonce::from_slice(&xnonce),
                    &[],
                    buf,
                    aes_gcm::aead::Tag::<XChaCha20Poly1305>::from_slice(tag),
                )
        }
    };
    result.map_err(|_| {
        format!("ss {what}解密校验失败（密码或 encrypt-method 可能不正确）")
    })
}

/// 自研 AES-GCM（NIST SP 800-38D，无 AAD）：aes-gcm crate
/// 只导出 Aes128Gcm/Aes256Gcm 别名，aes-192-gcm 走此路径
/// （基于本文件 AES 单块）。与 crate 实现的等价性由单元
/// 测试以 128/256 密钥交叉验证。
fn aes_gcm_seal_manual(
    key: &[u8],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Vec<u8> {
    let ciphertext = aes_gcm_ctr(key, nonce, plaintext);
    let tag = aes_gcm_tag(key, nonce, &ciphertext);
    let mut out = ciphertext;
    out.extend_from_slice(&tag);
    out
}

fn aes_gcm_open_manual(
    key: &[u8],
    nonce: &[u8; 12],
    sealed: &[u8],
    what: &str,
) -> Result<Vec<u8>, String> {
    if sealed.len() < TAG_LEN {
        return Err(format!("ss {what}过短"));
    }
    let (ciphertext, tag) = sealed.split_at(sealed.len() - TAG_LEN);
    let expected = aes_gcm_tag(key, nonce, ciphertext);
    let mut diff = 0u8;
    for i in 0..TAG_LEN {
        diff |= expected[i] ^ tag[i];
    }
    if diff != 0 {
        return Err(format!(
            "ss {what}解密校验失败（密码或 encrypt-method 可能不正确）"
        ));
    }
    Ok(aes_gcm_ctr(key, nonce, ciphertext))
}

/// GCM CTR：计数器块 nonce || counter32（大端），明文块从
/// counter=2 起。
fn aes_gcm_ctr(key: &[u8], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    aes_gcm_ctr_in_place(key, nonce, &mut out);
    out
}

fn aes_gcm_ctr_in_place(
    key: &[u8],
    nonce: &[u8; 12],
    data: &mut [u8],
) {
    let mut counter: u32 = 2;
    for chunk in data.chunks_mut(16) {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(nonce);
        block[12..].copy_from_slice(&counter.to_be_bytes());
        counter = counter.wrapping_add(1);
        let keystream = aes_block_encrypt(key, &block);
        for (byte, ks) in chunk.iter_mut().zip(keystream.iter()) {
            *byte ^= ks;
        }
    }
}

fn aes_gcm_tag(
    key: &[u8],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> [u8; 16] {
    let h = aes_block_encrypt(key, &[0u8; 16]);
    // GHASH：AAD 为空，输入为密文块（尾块补零）+ 长度块
    // [aad_bits=0 || ct_bits]。
    let mut y: u128 = 0;
    let h128 = u128::from_be_bytes(h);
    for chunk in ciphertext.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        y = gf128_mul(y ^ u128::from_be_bytes(block), h128);
    }
    let len_block = (ciphertext.len() as u128 * 8) as u128;
    y = gf128_mul(y ^ len_block, h128);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mask = aes_block_encrypt(key, &j0);
    let s = y.to_be_bytes();
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ mask[i];
    }
    tag
}

/// GF(2^128) 乘法（GCM 约定：位反射表示，约简多项式
/// x^128 + x^7 + x^2 + x + 1）。
fn gf128_mul(x: u128, y: u128) -> u128 {
    const R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;
    let mut z: u128 = 0;
    let mut v = y;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        if v & 1 == 1 {
            v = (v >> 1) ^ R;
        } else {
            v >>= 1;
        }
    }
    z
}

/// XChaCha20-Poly1305 seal（SIP004 xchacha 方法与
/// SS2022 ChaCha UDP 共用，24B nonce）。
fn xchacha_seal(
    key: &[u8],
    nonce: &[u8; 24],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| e.to_string())?
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: &[],
            },
        )
        .map_err(|_| "ss XChaCha 加密失败".to_string())
}

fn xchacha_open(
    key: &[u8],
    nonce: &[u8; 24],
    sealed: &[u8],
) -> Result<Vec<u8>, String> {
    if sealed.len() < TAG_LEN {
        return Err("ss XChaCha 响应过短".into());
    }
    XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| e.to_string())?
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: &[],
            },
        )
        .map_err(|_| {
            "ss XChaCha 解密校验失败（密码/PSK 或 encrypt-method \
             可能不正确）"
                .to_string()
        })
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// SIP022 时间戳须在 ±30 秒内（防重放）。
fn validate_timestamp(bytes: &[u8], now: u64) -> Result<(), String> {
    if bytes.len() != 8 {
        return Err("ss 2022 时间戳长度异常".into());
    }
    let mut seconds: u64 = 0;
    for &byte in bytes {
        seconds = (seconds << 8) | byte as u64;
    }
    let diff = (now as i64).abs_diff(seconds as i64);
    if diff > TIMESTAMP_TOLERANCE_SECS as u64 {
        return Err(format!(
            "ss 2022 时间戳偏差 {diff} 秒超过 30 秒（疑似重放或时钟不同步）"
        ));
    }
    Ok(())
}

// MARK: - 旧流加密 cipher

/// 旧流加密器（加密 = 解密 XOR keystream；CFB 需反馈密文）。
struct LegacyCipher {
    spec: LegacySpec,
    key: Vec<u8>,
    iv: Vec<u8>,
    keystream: Vec<u8>,
    offset: usize,
    counter: u64,
    /// CFB 当前块已产生的密文字节（跨 process 累积，满 16
    /// 字节即下一块反馈寄存器）。
    cfb_feedback: Vec<u8>,
    rc4_state: [u8; 256],
    rc4_i: usize,
    rc4_j: usize,
}

impl LegacyCipher {
    fn new(spec: LegacySpec, key: Vec<u8>, iv: Vec<u8>) -> Self {
        let mut rc4_state = [0u8; 256];
        for (i, slot) in rc4_state.iter_mut().enumerate() {
            *slot = i as u8;
        }
        if spec.kind == LegacyKind::Rc4Md5 {
            let mut material = key.clone();
            material.extend_from_slice(&iv);
            let session_key = md5(&material);
            let mut j = 0usize;
            for i in 0..256 {
                j = (j + rc4_state[i] as usize
                    + session_key[i % session_key.len()] as usize)
                    & 0xFF;
                rc4_state.swap(i, j);
            }
        }
        Self {
            spec,
            key,
            iv,
            keystream: Vec::new(),
            offset: 0,
            counter: 0,
            cfb_feedback: Vec::new(),
            rc4_state,
            rc4_i: 0,
            rc4_j: 0,
        }
    }

    fn process(&mut self, data: &[u8], encrypting: bool) -> Vec<u8> {
        let mut out = data.to_vec();
        self.process_in_place(&mut out, encrypting);
        out
    }

    /// 原地流加密/解密（TCP 热路径免整块分配）。
    fn process_in_place(&mut self, data: &mut [u8], encrypting: bool) {
        if self.spec.kind == LegacyKind::None {
            return;
        }
        if self.spec.kind == LegacyKind::AesCfb {
            self.process_cfb_in_place(data, encrypting);
            return;
        }
        for byte in data.iter_mut() {
            if self.offset >= self.keystream.len() {
                self.keystream = self.next_keystream_block();
                self.offset = 0;
            }
            *byte ^= self.keystream[self.offset];
            self.offset += 1;
        }
    }

    /// CFB128：keystream = AES(prev ciphertext block)
    /// （加密反馈输出密文、解密反馈输入密文，须在覆写
    /// 前取走输入字节；跨调用分片时反馈累积满 16 字节
    /// 才换寄存器，分片边界非 16 倍数不失步）。
    fn process_cfb_in_place(
        &mut self,
        data: &mut [u8],
        encrypting: bool,
    ) {
        let mut index = 0;
        while index < data.len() {
            if self.offset >= self.keystream.len() {
                let mut block = [0u8; 16];
                block.copy_from_slice(&self.iv[..16]);
                self.keystream =
                    aes_block_encrypt(&self.key, &block).to_vec();
                self.offset = 0;
            }
            let take = (16 - self.offset).min(data.len() - index);
            let mut feedback = [0u8; 16];
            for i in 0..take {
                let input = data[index + i];
                let output =
                    input ^ self.keystream[self.offset + i];
                feedback[i] = if encrypting { output } else { input };
                data[index + i] = output;
            }
            self.cfb_feedback
                .extend_from_slice(&feedback[..take]);
            if self.cfb_feedback.len() == 16 {
                self.iv = std::mem::take(&mut self.cfb_feedback);
            }
            self.offset += take;
            index += take;
        }
    }

    fn next_keystream_block(&mut self) -> Vec<u8> {
        match self.spec.kind {
            LegacyKind::AesCtr => {
                // CTR：IV 作 128 位大端计数器 + counter。
                let mut block = [0u8; 16];
                block.copy_from_slice(&self.iv[..16]);
                let mut carry = self.counter;
                let mut position = 15isize;
                while carry > 0 && position >= 0 {
                    let sum = block[position as usize] as u64
                        + (carry & 0xFF);
                    block[position as usize] = sum as u8;
                    carry = (carry >> 8) + (sum >> 8);
                    position -= 1;
                }
                self.counter += 1;
                aes_block_encrypt(&self.key, &block).to_vec()
            }
            LegacyKind::ChaCha20 => {
                let counter = self.counter;
                self.counter += 1;
                chacha_block(&self.key, &self.iv, counter, false)
            }
            LegacyKind::ChaCha20Ietf => {
                let counter = self.counter;
                self.counter += 1;
                chacha_block(&self.key, &self.iv, counter, true)
            }
            LegacyKind::Salsa20 => {
                let counter = self.counter;
                self.counter += 1;
                salsa_block(&self.key, &self.iv, counter)
            }
            LegacyKind::Rc4Md5 => {
                let mut out = vec![0u8; 1024];
                for slot in out.iter_mut() {
                    self.rc4_i = (self.rc4_i + 1) & 0xFF;
                    self.rc4_j = (self.rc4_j
                        + self.rc4_state[self.rc4_i] as usize)
                        & 0xFF;
                    self.rc4_state.swap(self.rc4_i, self.rc4_j);
                    let sum = (self.rc4_state[self.rc4_i] as usize
                        + self.rc4_state[self.rc4_j] as usize)
                        & 0xFF;
                    *slot = self.rc4_state[sum];
                }
                out
            }
            LegacyKind::AesCfb | LegacyKind::None => vec![0u8; 16],
        }
    }
}

fn le_words(data: &[u8]) -> Vec<u32> {
    data.chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

fn words_to_bytes(words: &[u32; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    for word in words {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out
}

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// ChaCha20 块：ietf=true 为 12B nonce + 32 位计数器，
/// 否则为原始 8B nonce + 64 位计数器。
fn chacha_block(
    key: &[u8],
    nonce: &[u8],
    counter: u64,
    ietf: bool,
) -> Vec<u8> {
    let mut state: [u32; 16] = [
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    state[4..12].copy_from_slice(&le_words(key));
    if ietf {
        state[12] = counter as u32;
        state[13..16].copy_from_slice(&le_words(nonce));
    } else {
        state[12] = counter as u32;
        state[13] = (counter >> 32) as u32;
        state[14..16].copy_from_slice(&le_words(nonce));
    }
    let initial = state;
    for _ in 0..10 {
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }
    for i in 0..16 {
        state[i] = state[i].wrapping_add(initial[i]);
    }
    words_to_bytes(&state)
}

/// Salsa20 块（8B nonce + 64 位计数器）。
fn salsa_block(key: &[u8], nonce: &[u8], counter: u64) -> Vec<u8> {
    let k = le_words(key);
    let n = le_words(nonce);
    let mut s: [u32; 16] = [
        0x61707865, k[0], k[1], k[2],
        k[3], 0x3320646e, n[0], n[1],
        counter as u32, (counter >> 32) as u32,
        0x79622d32, k[4], k[5], k[6],
        k[7], 0x6b206574,
    ];
    let initial = s;
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[b] ^= s[a].wrapping_add(s[d]).rotate_left(7);
        s[c] ^= s[b].wrapping_add(s[a]).rotate_left(9);
        s[d] ^= s[c].wrapping_add(s[b]).rotate_left(13);
        s[a] ^= s[d].wrapping_add(s[c]).rotate_left(18);
    }
    for _ in 0..10 {
        qr(&mut s, 0, 4, 8, 12);
        qr(&mut s, 5, 9, 13, 1);
        qr(&mut s, 10, 14, 2, 6);
        qr(&mut s, 15, 3, 7, 11);
        qr(&mut s, 0, 1, 2, 3);
        qr(&mut s, 5, 6, 7, 4);
        qr(&mut s, 10, 11, 8, 9);
        qr(&mut s, 15, 12, 13, 14);
    }
    for i in 0..16 {
        s[i] = s[i].wrapping_add(initial[i]);
    }
    words_to_bytes(&s)
}

// MARK: - TCP 编解码状态机

/// 发送侧编码器（首包已由 build_initial 发出）。
enum Encoder {
    Aead {
        method: Method,
        key: Vec<u8>,
        nonce: u64,
        max_chunk: usize,
    },
    Legacy(LegacyCipher),
}

impl Encoder {
    fn max_chunk(&self) -> usize {
        match self {
            Encoder::Aead { max_chunk, .. } => *max_chunk,
            Encoder::Legacy(_) => LEGACY_MAX_CHUNK,
        }
    }

    /// 加密一个分块（调用方保证 data.len() <= max_chunk()）。
    fn encode(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        self.encode_into(data, &mut out)?;
        Ok(out)
    }

    /// encode 的复用缓冲版：out 清空后原地加密写入，
    /// 容量跨分块复用（SsStream 写缓冲），热路径零分配、
    /// 明文只拷贝一次进写缓冲。
    fn encode_into(
        &mut self,
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        out.clear();
        match self {
            Encoder::Aead {
                method,
                key,
                nonce,
                ..
            } => {
                out.reserve(2 + TAG_LEN + data.len() + TAG_LEN);
                out.extend_from_slice(
                    &(data.len() as u16).to_be_bytes(),
                );
                let tag = aead_seal_in_place(
                    method.cipher,
                    key,
                    &nonce_bytes(*nonce),
                    &mut out[..2],
                )?;
                *nonce += 1;
                out.extend_from_slice(&tag);
                let start = out.len();
                out.extend_from_slice(data);
                let tag = aead_seal_in_place(
                    method.cipher,
                    key,
                    &nonce_bytes(*nonce),
                    &mut out[start..],
                )?;
                *nonce += 1;
                out.extend_from_slice(&tag);
                Ok(())
            }
            Encoder::Legacy(cipher) => {
                out.extend_from_slice(data);
                cipher.process_in_place(out, true);
                Ok(())
            }
        }
    }
}

/// 接收侧解码阶段（AEAD / SS2022）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Salt,
    /// SS2022 响应固定头。
    FixedHeader,
    Length,
    Payload(usize),
}

/// 接收侧解码器：从 wire 缓冲推进一格，容忍任意 TCP 分片。
enum Decoder {
    Aead {
        method: Method,
        /// SIP004 为主密钥，SIP022 为 uPSK。
        base_key: Vec<u8>,
        /// SS2022 请求 salt（响应固定头回显校验用）。
        request_salt: Vec<u8>,
        stage: Stage,
        key: Option<Vec<u8>>,
        nonce: u64,
    },
    Legacy {
        spec: LegacySpec,
        key: Vec<u8>,
        cipher: Option<LegacyCipher>,
    },
}

impl Decoder {
    /// 对端关闭时是否恰好停在帧边界（干净 EOF）。wire 为尚未
    /// 消费的密文字节数。
    fn at_boundary(&self, wire_len: usize) -> bool {
        if wire_len != 0 {
            return false;
        }
        match self {
            Decoder::Aead { stage, .. } => {
                // Salt 阶段 0 字节 = 服务端未发任何数据就关闭，
                // 按正常关闭处理（上层结束连接）。
                matches!(stage, Stage::Salt | Stage::Length)
            }
            Decoder::Legacy { .. } => true,
        }
    }

    /// 推进一格：消耗 wire 前缀，解密明文追加到 plain。
    /// 返回是否消耗了字节（false = 需要更多密文）。
    ///
    /// wire 为 BytesMut：advance 推进游标 O(1)，此前
    /// Vec::drain(..need) 每帧把剩余密文整体 memmove，
    /// 一次读入多帧时近似平方级搬移；解密原地进行，
    /// 不再 drain-collect 出 sealed 再分配明文。
    fn step(
        &mut self,
        wire: &mut BytesMut,
        plain: &mut Vec<u8>,
    ) -> Result<bool, String> {
        match self {
            Decoder::Legacy { spec, key, cipher } => {
                if cipher.is_none() {
                    if wire.len() < spec.iv_len {
                        return Ok(false);
                    }
                    let iv = wire.split_to(spec.iv_len).to_vec();
                    *cipher = Some(LegacyCipher::new(
                        *spec,
                        key.clone(),
                        iv,
                    ));
                    return Ok(true);
                }
                if wire.is_empty() {
                    return Ok(false);
                }
                cipher
                    .as_mut()
                    .expect("legacy cipher")
                    .process_in_place(wire, false);
                plain.extend_from_slice(wire);
                wire.clear();
                Ok(true)
            }
            Decoder::Aead {
                method,
                base_key,
                request_salt,
                stage,
                key,
                nonce,
            } => match *stage {
                Stage::Salt => {
                    if wire.len() < method.key_len {
                        return Ok(false);
                    }
                    let salt = wire.split_to(method.key_len);
                    *key = Some(if method.is2022 {
                        ss2022_session_subkey(
                            base_key,
                            &salt,
                            method.key_len,
                        )
                    } else {
                        hkdf_sha1_subkey(
                            base_key,
                            &salt,
                            method.key_len,
                        )
                    });
                    *stage = if method.is2022 {
                        Stage::FixedHeader
                    } else {
                        Stage::Length
                    };
                    Ok(true)
                }
                Stage::FixedHeader => {
                    // type(1) + timestamp(8) + 请求 salt 回显
                    // (key_len) + 首个载荷长度(2)
                    let plain_len = 1 + 8 + method.key_len + 2;
                    let need = plain_len + TAG_LEN;
                    if wire.len() < need {
                        return Ok(false);
                    }
                    let mut tag = [0u8; TAG_LEN];
                    tag.copy_from_slice(&wire[plain_len..need]);
                    aead_open_in_place(
                        method.cipher,
                        key.as_deref().expect("recv key"),
                        &nonce_bytes(*nonce),
                        &mut wire[..plain_len],
                        &tag,
                        "2022 响应固定头",
                    )?;
                    *nonce += 1;
                    if wire[0] != 1 {
                        return Err("ss 2022 响应头 type 不符".into());
                    }
                    validate_timestamp(&wire[1..9], now_secs())?;
                    if wire[9..9 + method.key_len] != request_salt[..] {
                        return Err(
                            "ss 2022 响应头请求 salt 回显不符（疑似重放）"
                                .into(),
                        );
                    }
                    let len = u16::from_be_bytes([
                        wire[plain_len - 2],
                        wire[plain_len - 1],
                    ]) as usize;
                    wire.advance(need);
                    *stage = Stage::Payload(len);
                    Ok(true)
                }
                Stage::Length => {
                    let need = 2 + TAG_LEN;
                    if wire.len() < need {
                        return Ok(false);
                    }
                    let mut tag = [0u8; TAG_LEN];
                    tag.copy_from_slice(&wire[2..need]);
                    aead_open_in_place(
                        method.cipher,
                        key.as_deref().expect("recv key"),
                        &nonce_bytes(*nonce),
                        &mut wire[..2],
                        &tag,
                        "长度块",
                    )?;
                    *nonce += 1;
                    let len =
                        u16::from_be_bytes([wire[0], wire[1]])
                            as usize;
                    if !method.is2022 && len > AEAD_MAX_CHUNK {
                        return Err(format!(
                            "ss payload 长度超限：{len}（密码或方法可能不正确）"
                        ));
                    }
                    wire.advance(need);
                    *stage = Stage::Payload(len);
                    Ok(true)
                }
                Stage::Payload(len) => {
                    let need = len + TAG_LEN;
                    if wire.len() < need {
                        return Ok(false);
                    }
                    let mut tag = [0u8; TAG_LEN];
                    tag.copy_from_slice(&wire[len..need]);
                    aead_open_in_place(
                        method.cipher,
                        key.as_deref().expect("recv key"),
                        &nonce_bytes(*nonce),
                        &mut wire[..len],
                        &tag,
                        "payload 块",
                    )?;
                    *nonce += 1;
                    plain.extend_from_slice(&wire[..len]);
                    wire.advance(need);
                    *stage = Stage::Length;
                    Ok(true)
                }
            },
        }
    }
}

/// SIP023 TCP identity headers：每 iPSK 一层 16B，
/// subkey=BLAKE3-derive("shadowsocks 2022 identity subkey",
/// iPSK||salt)，明文=BLAKE3(nextPSK)[:16]，AES 单块加密。
fn tcp_identity_headers(chain: &[Vec<u8>], salt: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if chain.len() <= 1 {
        return out;
    }
    for i in 0..chain.len() - 1 {
        let mut material = chain[i].clone();
        material.extend_from_slice(salt);
        let subkey = blake3::derive_key(
            "shadowsocks 2022 identity subkey",
            &material,
            chain[i].len(),
        );
        let hash = blake3::hash(&chain[i + 1], 16);
        let mut plain = [0u8; 16];
        plain.copy_from_slice(&hash);
        out.extend_from_slice(&aes_block_encrypt(&subkey, &plain));
    }
    out
}

/// SIP023 UDP identity headers：明文 =
/// BLAKE3(nextPSK)[:16] XOR (sessionID||packetID)，以 iPSK
/// 本身 AES 单块加密。
fn udp_identity_headers(
    chain: &[Vec<u8>],
    separate_plain: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::new();
    if chain.len() <= 1 {
        return out;
    }
    for i in 0..chain.len() - 1 {
        let hash = blake3::hash(&chain[i + 1], 16);
        let mut plain = [0u8; 16];
        for j in 0..16 {
            plain[j] = hash[j] ^ separate_plain[j];
        }
        out.extend_from_slice(&aes_block_encrypt(&chain[i], &plain));
    }
    out
}

/// 构造首包字节与收发状态机。SS2022 无初始载荷时 padding
/// 必须非零，取 1..=64 随机（探测防护要求首包一次写出，
/// 调用方 write_all 整个 initial）。
fn build_initial(
    prepared: &Prepared,
    address_header: &[u8],
    transform: Option<&mut (dyn PlainTransform + '_)>,
) -> Result<(Vec<u8>, Encoder, Decoder), String> {
    match prepared {
        Prepared::Aead { method, master_key } => {
            let salt = crate::random_bytes(method.key_len);
            let send_key = hkdf_sha1_subkey(
                master_key,
                &salt,
                method.key_len,
            );
            let mut encoder = Encoder::Aead {
                method: *method,
                key: send_key,
                nonce: 0,
                max_chunk: AEAD_MAX_CHUNK,
            };
            let plain = match transform {
                Some(transform) => {
                    transform.set_key_iv(master_key, &salt);
                    transform.pre_encrypt(address_header)?
                }
                None => address_header.to_vec(),
            };
            let chunk = encoder.encode(&plain)?;
            let mut wire = salt;
            wire.extend_from_slice(&chunk);
            let decoder = Decoder::Aead {
                method: *method,
                base_key: master_key.clone(),
                request_salt: Vec::new(),
                stage: Stage::Salt,
                key: None,
                nonce: 0,
            };
            Ok((wire, encoder, decoder))
        }
        Prepared::Ss2022 { method, chain } => {
            let salt = crate::random_bytes(method.key_len);
            let padding =
                1 + (crate::random_bytes(1)[0] as usize % 64);
            let wire = build_ss2022_initial(
                *method,
                chain,
                address_header,
                &salt,
                padding,
                now_secs(),
            );
            let upsk = chain.last().expect("psk chain");
            let send_key = ss2022_session_subkey(
                upsk,
                &salt,
                method.key_len,
            );
            let encoder = Encoder::Aead {
                method: *method,
                key: send_key,
                // 固定头 nonce=0、变量头 nonce=1，后续 chunk 从 2 起。
                nonce: 2,
                max_chunk: SS2022_MAX_CHUNK,
            };
            let decoder = Decoder::Aead {
                method: *method,
                base_key: upsk.clone(),
                request_salt: salt,
                stage: Stage::Salt,
                key: None,
                nonce: 0,
            };
            Ok((wire, encoder, decoder))
        }
        Prepared::Legacy { spec, key } => {
            let iv = crate::random_bytes(spec.iv_len);
            let mut cipher =
                LegacyCipher::new(*spec, key.clone(), iv.clone());
            let plain = match transform {
                Some(transform) => {
                    transform.set_key_iv(key, &iv);
                    transform.pre_encrypt(address_header)?
                }
                None => address_header.to_vec(),
            };
            let encrypted = cipher.process(&plain, true);
            let mut wire = iv;
            wire.extend_from_slice(&encrypted);
            let decoder = Decoder::Legacy {
                spec: *spec,
                key: key.clone(),
                cipher: None,
            };
            Ok((wire, Encoder::Legacy(cipher), decoder))
        }
    }
}

/// SS2022 首包：salt + identity headers + AEAD(固定头) +
/// AEAD(变量头)。固定头 type=0/timestamp/变量头长度；变量头
/// 地址头 + padding 长度 + padding。
fn build_ss2022_initial(
    method: Method,
    chain: &[Vec<u8>],
    address_header: &[u8],
    salt: &[u8],
    padding_len: usize,
    timestamp: u64,
) -> Vec<u8> {
    debug_assert!(padding_len <= MAX_PADDING);
    let upsk = chain.last().expect("psk chain");
    let key = ss2022_session_subkey(upsk, salt, method.key_len);
    let mut variable = address_header.to_vec();
    variable.extend_from_slice(&(padding_len as u16).to_be_bytes());
    if padding_len > 0 {
        variable.extend(crate::random_bytes(padding_len));
    }
    let mut fixed = vec![0u8]; // type = client stream
    fixed.extend_from_slice(&timestamp.to_be_bytes());
    fixed.extend_from_slice(&(variable.len() as u16).to_be_bytes());
    let mut wire = salt.to_vec();
    wire.extend(tcp_identity_headers(chain, salt));
    wire.extend(
        aead_seal(method.cipher, &key, &nonce_bytes(0), &fixed)
            .expect("ss2022 固定头加密"),
    );
    wire.extend(
        aead_seal(method.cipher, &key, &nonce_bytes(1), &variable)
            .expect("ss2022 变量头加密"),
    );
    wire
}

// MARK: - TCP 流（AsyncRead + AsyncWrite）

/// ss 隧道流：读方向流式解密分块，写方向加密分块。
/// 缓冲有界：wire 只累积到下一帧所需长度（最大
/// 0xFFFF+16）再加一次内层读（16KiB）；plain 至多一个
/// payload 分块；写缓冲至多一个加密分块，上一分块未排空前
/// poll_write 返回 Pending（背压）。半关闭：poll_shutdown
/// 排空写缓冲后对内层流 shutdown，读方向不受影响。
struct SsStream {
    inner: BoxStream,
    encoder: Encoder,
    decoder: Decoder,
    transform: Option<BoxPlainTransform>,
    /// plain 是否已过 post_decrypt（防重复变换同一块）。
    plain_transformed: bool,
    wire: BytesMut,
    plain: Vec<u8>,
    plain_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    /// 机会性 flush 时的写错误：数据已被 poll_write 接受，
    /// 错误延迟到下一次 poll_write/flush/shutdown 报告，
    /// 避免调用方重试导致重复发送。
    write_error: Option<(std::io::ErrorKind, String)>,
    eof: bool,
    write_closed: bool,
}

impl SsStream {
    fn new(
        inner: BoxStream,
        encoder: Encoder,
        decoder: Decoder,
        transform: Option<BoxPlainTransform>,
    ) -> Self {
        Self {
            inner,
            encoder,
            decoder,
            transform,
            plain_transformed: false,
            wire: BytesMut::new(),
            plain: Vec::new(),
            plain_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            write_error: None,
            eof: false,
            write_closed: false,
        }
    }

    /// 尽量排空写缓冲。Ready(Ok) = 已排空；Pending = 内层
    /// 背压（waker 已注册）；Ready(Err) = 内层写错误。
    fn flush_write_buf(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner)
                .poll_write(cx, &self.write_buf[self.write_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "ss 内层流写返回 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn take_write_error(&mut self) -> Option<std::io::Error> {
        self.write_error
            .take()
            .map(|(kind, msg)| std::io::Error::new(kind, msg))
    }
}

impl AsyncRead for SsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.transform.is_some()
                && !this.plain_transformed
                && this.plain_pos == 0
                && !this.plain.is_empty()
            {
                let decrypted = std::mem::take(&mut this.plain);
                match this
                    .transform
                    .as_deref_mut()
                    .expect("transform")
                    .post_decrypt(&decrypted)
                {
                    Ok(plain) => {
                        // 变换后为空（auth 帧未齐）：继续读密文，
                        // 不能把空当 EOF。
                        this.plain_transformed = !plain.is_empty();
                        this.plain = plain;
                        if this.plain.is_empty() {
                            // 落到下方读更多密文（decoder.step
                            // 对空 wire 返回 false）。
                        }
                    }
                    Err(e) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            e,
                        )));
                    }
                }
            }
            if this.plain_pos < this.plain.len() {
                let n = (this.plain.len() - this.plain_pos)
                    .min(buf.remaining());
                buf.put_slice(
                    &this.plain[this.plain_pos..this.plain_pos + n],
                );
                this.plain_pos += n;
                if this.plain_pos == this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                    this.plain_transformed = false;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.decoder.step(&mut this.wire, &mut this.plain) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e,
                    )));
                }
            }
            // 需要更多密文：直接读入 wire 空余容量
            // （此前栈上 16KiB tmp 中转再 extend 拷贝）。
            if this.wire.capacity() - this.wire.len() < 16 * 1024 {
                this.wire.reserve(16 * 1024);
            }
            let spare = this.wire.spare_capacity_mut();
            let mut read_buf = ReadBuf::uninit(spare);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf)
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    if n == 0 {
                        if this.decoder.at_boundary(this.wire.len()) {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            format!(
                                "ss 连接被截断（残留 {} 字节密文）",
                                this.wire.len()
                            ),
                        )));
                    }
                    // SAFETY: poll_read 已把 n 字节写入
                    // spare 前缀（ReadBuf filled 契约），
                    // advance_mut 把它们纳入 wire 长度。
                    unsafe { this.wire.advance_mut(n) };
                }
            }
        }
    }
}

impl AsyncWrite for SsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "ss 流已半关闭写方向",
            )));
        }
        if let Some(e) = self.take_write_error() {
            return Poll::Ready(Err(e));
        }
        // 背压：上一加密分块未排空前不接受新数据。
        match self.flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max_input = self
            .transform
            .as_deref()
            .map(|t| t.max_input_chunk())
            .unwrap_or(usize::MAX);
        let take = buf
            .len()
            .min(self.encoder.max_chunk())
            .min(max_input.max(1));
        // 无变换时直接以借用切片加密进复用写缓冲，
        // 不再每块 to_vec 明文 + 新分配密文 Vec。
        let transformed;
        let plain: &[u8] = match self.transform.as_deref_mut() {
            Some(transform) => match transform.pre_encrypt(&buf[..take]) {
                Ok(plain) => {
                    transformed = plain;
                    &transformed
                }
                Err(e) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e,
                    )));
                }
            },
            None => &buf[..take],
        };
        let Self {
            encoder, write_buf, ..
        } = &mut *self;
        match encoder.encode_into(plain, write_buf) {
            Ok(()) => {
                self.write_pos = 0;
            }
            Err(e) => {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    e,
                )));
            }
        }
        // 机会性 flush：错误延迟报告（数据已被接受）。
        if let Poll::Ready(Err(e)) = self.flush_write_buf(cx) {
            self.write_error = Some((e.kind(), e.to_string()));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(e) = self.take_write_error() {
            return Poll::Ready(Err(e));
        }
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
        if let Some(e) = self.take_write_error() {
            return Poll::Ready(Err(e));
        }
        match self.flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(result) => {
                self.write_closed = true;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

// MARK: - SIP003 plugin（simple-obfs / v2ray-plugin）
//
// 线格式按真实服务端行为实现并经互通实测（见
// docs/interop-testing.md）：simple-obfs 0.0.5 obfs-server、
// v2ray-plugin 1.5.0 server。只参考公开协议行为，不搬代码。

/// 解析后的插件包装方式。
enum SsPlugin {
    ObfsHttp { host: String, uri: String },
    ObfsTls { host: String },
    V2rayWs { tls: bool, host: String, path: String, mux: usize },
}

/// SIP003 选项切分：分号分隔，\; \= \\ 反斜杠转义。
fn split_plugin_opts(raw: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ';' {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    if escaped {
        current.push('\\');
    }
    parts.push(current);
    parts
}

/// 解析 plugin / plugin_opts。无插件返回 None；未知插件、
/// 模式明确报错。plugin 值本身可带参数
/// （obfs-local;obfs=http;obfs-host=x）。
fn parse_plugin(
    ss: &SsConfig,
    node_host: &str,
) -> Result<Option<SsPlugin>, String> {
    let raw = ss.plugin.trim();
    if raw.is_empty() {
        if ss.plugin_opts.trim().is_empty() {
            return Ok(None);
        }
        return Err(
            "ss 配置有 plugin-opts 但缺 plugin 名".into(),
        );
    }
    let mut parts = split_plugin_opts(raw);
    let name = parts.remove(0).trim().to_ascii_lowercase();
    let mut opts: HashMap<String, String> = HashMap::new();
    let mut flags: HashSet<String> = HashSet::new();
    let mut absorb = |list: Vec<String>| {
        for part in list {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            match part.split_once('=') {
                Some((k, v)) => {
                    opts.insert(
                        k.trim().to_ascii_lowercase(),
                        v.trim().to_string(),
                    );
                }
                None => {
                    flags.insert(part.to_ascii_lowercase());
                }
            }
        }
    };
    absorb(parts);
    absorb(split_plugin_opts(&ss.plugin_opts));
    let host_of = |keys: &[&str]| -> String {
        for key in keys {
            if let Some(v) = opts.get(*key) {
                if !v.is_empty() {
                    return v.clone();
                }
            }
        }
        node_host.to_string()
    };
    match name.as_str() {
        "obfs-local" | "obfs" | "simple-obfs" => {
            let mode = opts
                .get("obfs")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "http".into());
            let host = host_of(&["obfs-host", "host"]);
            if host.is_empty() {
                return Err("ss obfs 缺少 obfs-host".into());
            }
            match mode.as_str() {
                "http" => {
                    let mut uri = opts
                        .get("obfs-uri")
                        .cloned()
                        .unwrap_or_else(|| "/".into());
                    if !uri.starts_with('/') {
                        uri = format!("/{uri}");
                    }
                    Ok(Some(SsPlugin::ObfsHttp { host, uri }))
                }
                "tls" => Ok(Some(SsPlugin::ObfsTls { host })),
                other => Err(format!(
                    "ss obfs 模式 {other} 未实现（支持 http/tls）"
                )),
            }
        }
        "v2ray-plugin" | "v2ray" => {
            let mode = opts
                .get("mode")
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| "websocket".into());
            if mode != "websocket" && mode != "ws" {
                return Err(format!(
                    "v2ray-plugin mode={mode} 未实现（仅 websocket）"
                ));
            }
            // 服务端恒按 Mux.Cool 解帧（mux=0 的裸字节流
            // 会被服务端以 invalid metalen 拒绝，实测确认）：
            // mux=0/1 单会话封装，mux>1 入多路复用池
            // （一条 WS 多个 session，见 MuxPool）。
            let mux = match opts.get("mux") {
                Some(value) => value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| {
                        format!("v2ray-plugin mux 值无效：{value}")
                    })?,
                None => 1,
            };
            if mux > MUX_MAX_CAPACITY {
                return Err(format!(
                    "v2ray-plugin mux={mux} 过大（上限 {MUX_MAX_CAPACITY}）"
                ));
            }
            let tls = flags.contains("tls")
                || matches!(
                    opts.get("tls")
                        .map(|s| s.to_ascii_lowercase())
                        .as_deref(),
                    Some("true" | "1" | "yes")
                );
            let host = host_of(&["host"]);
            if host.is_empty() {
                return Err("v2ray-plugin 缺少 host".into());
            }
            let mut path = opts
                .get("path")
                .cloned()
                .unwrap_or_else(|| "/".into());
            if !path.starts_with('/') {
                path = format!("/{path}");
            }
            Ok(Some(SsPlugin::V2rayWs { tls, host, path, mux }))
        }
        other => Err(format!(
            "ss plugin {other} 未实现（支持 simple-obfs http/tls、\
             v2ray-plugin websocket）"
        )),
    }
}

/// 把插件包装到已建连的传输流上（v2ray 含 TLS/WS 握手）。
async fn wrap_plugin(
    cfg: &NodeConfig,
    raw: BoxStream,
    plugin: SsPlugin,
) -> Result<BoxStream, String> {
    match plugin {
        SsPlugin::ObfsHttp { host, uri } => Ok(Box::pin(
            PluginStream::new(raw, ObfsState::new(ObfsMode::Http { host, uri })),
        )),
        SsPlugin::ObfsTls { host } => Ok(Box::pin(
            PluginStream::new(raw, ObfsState::new(ObfsMode::Tls { host })),
        )),
        SsPlugin::V2rayWs { tls, host, path, mux: _ } => {
            let stream: BoxStream = if tls {
                let opts = crate::tls_client::TlsOptions {
                    skip_cert_verify: cfg.skip_cert_verify,
                    pin_sha256: None,
                    cert_der: None,
                    alpn: vec![b"http/1.1".to_vec()],
                    client_random: None,
                    ..Default::default()
                };
                Box::pin(
                    crate::tls_client::tls_wrap(raw, &host, &opts)
                        .await?,
                )
            } else {
                raw
            };
            let ws = crate::trojan_vmess::ws_connect(
                stream, &host, &path,
            )
            .await?;
            Ok(Box::pin(PluginStream::new(ws, MuxState::new())))
        }
    }
}

/// 插件流通用骨架：写方向编码进 write_buf 后排空（背压语义
/// 与 SsStream 一致），读方向增量解码到 plain 队列。
struct PluginStream<S> {
    inner: BoxStream,
    state: S,
    wire: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_error: Option<(std::io::ErrorKind, String)>,
    eof: bool,
    write_closed: bool,
}

trait PluginState {
    /// 编码一次写（take 字节数由 max_write 决定）；shutdown
    /// 前的收尾帧（如 Mux End）由 finish 产生。
    fn encode(&mut self, data: &[u8], out: &mut Vec<u8>);
    fn finish(&mut self, _out: &mut Vec<u8>) {}
    /// 从 wire 增量解码到 plain；Ok(true)=有进展，
    /// Ok(false)=需要更多字节。eof 时 wire 残留的判定由
    /// at_boundary 决定（true=干净结束）。
    fn decode(
        &mut self,
        wire: &mut Vec<u8>,
        plain: &mut Vec<u8>,
    ) -> Result<bool, String>;
    fn at_boundary(&self, wire_len: usize) -> bool {
        wire_len == 0
    }
    /// 协议层已结束（如 Mux End）：读方向报 EOF，不等内层关。
    fn finished(&self) -> bool {
        false
    }
}

impl<S> PluginStream<S> {
    fn new(inner: BoxStream, state: S) -> Self {
        Self {
            inner,
            state,
            wire: Vec::new(),
            plain: Vec::new(),
            plain_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            write_error: None,
            eof: false,
            write_closed: false,
        }
    }

    fn flush_write_buf(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner)
                .poll_write(cx, &self.write_buf[self.write_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "ss plugin 内层流写返回 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn take_write_error(&mut self) -> Option<std::io::Error> {
        self.write_error
            .take()
            .map(|(kind, msg)| std::io::Error::new(kind, msg))
    }
}

impl<S: PluginState + Unpin> AsyncRead for PluginStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_pos < this.plain.len() {
                let n = (this.plain.len() - this.plain_pos)
                    .min(buf.remaining());
                buf.put_slice(
                    &this.plain[this.plain_pos..this.plain_pos + n],
                );
                this.plain_pos += n;
                if this.plain_pos == this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.state.decode(&mut this.wire, &mut this.plain)
            {
                Ok(true) => continue,
                Ok(false) => {
                    if this.state.finished() {
                        this.eof = true;
                        continue;
                    }
                }
                Err(e) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e,
                    )));
                }
            }
            let mut tmp = [0u8; 16 * 1024];
            let mut read_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf)
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    if n == 0 {
                        if this.state.at_boundary(this.wire.len()) {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            format!(
                                "ss plugin 连接被截断（残留 {} 字节）",
                                this.wire.len()
                            ),
                        )));
                    }
                    this.wire.extend_from_slice(&tmp[..n]);
                }
            }
        }
    }
}

impl<S: PluginState + Unpin> AsyncWrite for PluginStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "ss plugin 流已半关闭写方向",
            )));
        }
        if let Some(e) = this.take_write_error() {
            return Poll::Ready(Err(e));
        }
        match this.flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 单次接受上限封顶编码缓冲（守隧道内存）。
        let take = buf.len().min(32 * 1024);
        this.state.encode(&buf[..take], &mut this.write_buf);
        if let Poll::Ready(Err(e)) = this.flush_write_buf(cx) {
            this.write_error = Some((e.kind(), e.to_string()));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.take_write_error() {
            return Poll::Ready(Err(e));
        }
        match this.flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {
                Pin::new(&mut this.inner).poll_flush(cx)
            }
            other => other,
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.take_write_error() {
            return Poll::Ready(Err(e));
        }
        if !this.write_closed {
            // 先排空待发，再追加收尾帧（Mux End）一并排空。
            match this.flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            this.state.finish(&mut this.write_buf);
            this.write_closed = true;
        }
        match this.flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// MARK: simple-obfs

enum ObfsMode {
    Http { host: String, uri: String },
    Tls { host: String },
}

struct ObfsState {
    mode: ObfsMode,
    sent_first: bool,
    /// http：响应头已剥离；tls：握手记录已剥离（见 decode）。
    recv_ready: bool,
    /// tls 接收阶段：0=等 ServerHello，1=等 CCS/Finished，
    /// 2=数据记录。
    tls_stage: u8,
}

impl ObfsState {
    fn new(mode: ObfsMode) -> Self {
        Self {
            mode,
            sent_first: false,
            recv_ready: false,
            tls_stage: 0,
        }
    }
}

/// simple-obfs http 首包请求头（形态与 obfs-local 一致；
/// Content-Length 为首包载荷长度）。
fn obfs_http_request(host: &str, uri: &str, payload_len: usize) -> Vec<u8> {
    let key = crate::snell::base64_encode(&crate::random_bytes(16));
    format!(
        "GET {uri} HTTP/1.1\r\nHost: {host}\r\n\
         User-Agent: curl/7.30.1\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n\
         Content-Length: {payload_len}\r\n\r\n"
    )
    .into_bytes()
}

/// simple-obfs tls 首包：伪造 ClientHello，载荷装进 session
/// ticket 扩展（0023），其后 SNI 等扩展形态与 obfs-local
/// 一致。ticket 载荷上限由调用方保证记录长度 fits u16。
fn obfs_tls_client_hello(host: &str, payload: &[u8]) -> Vec<u8> {
    let mut ext = Vec::new();
    // session ticket = 首包载荷。
    ext.extend_from_slice(&[0x00, 0x23]);
    ext.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    ext.extend_from_slice(payload);
    // SNI。
    let host_b = host.as_bytes();
    ext.extend_from_slice(&[0x00, 0x00]);
    ext.extend_from_slice(&((host_b.len() + 5) as u16).to_be_bytes());
    ext.extend_from_slice(&((host_b.len() + 3) as u16).to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&(host_b.len() as u16).to_be_bytes());
    ext.extend_from_slice(host_b);
    // ec point formats / supported groups / signature algorithms
    // / encrypt-then-mac / extended master secret。
    ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02]);
    ext.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17,
        0x00, 0x19, 0x00, 0x18,
    ]);
    ext.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02,
        0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01,
        0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03,
        0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
    ]);
    ext.extend_from_slice(&[0x00, 0x16, 0x00, 0x00]);
    ext.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    // random：4 字节时间戳 + 28 字节随机（与 obfs-local 同形）。
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    body.extend_from_slice(&ts.to_be_bytes());
    body.extend_from_slice(&crate::random_bytes(28));
    body.push(32);
    body.extend_from_slice(&crate::random_bytes(32));
    // cipher suites（与 obfs-local 同表）。
    let ciphers: &[u8] = &[
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8,
        0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f, 0x00, 0x9e, 0xc0, 0x24,
        0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67,
        0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13,
        0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d, 0x00, 0x3c,
        0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ];
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(ciphers);
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut out = Vec::with_capacity(body.len() + 9);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
    out.push(0x01);
    out.extend_from_slice(&[
        (body.len() >> 16) as u8,
        (body.len() >> 8) as u8,
        body.len() as u8,
    ]);
    out.extend_from_slice(&body);
    out
}

impl PluginState for ObfsState {
    fn encode(&mut self, data: &[u8], out: &mut Vec<u8>) {
        match &self.mode {
            ObfsMode::Http { host, uri } => {
                if !self.sent_first {
                    self.sent_first = true;
                    out.extend_from_slice(&obfs_http_request(
                        host,
                        uri,
                        data.len(),
                    ));
                }
                out.extend_from_slice(data);
            }
            ObfsMode::Tls { host } => {
                let mut rest = data;
                if !self.sent_first {
                    self.sent_first = true;
                    // ticket 载荷封顶，保证 ClientHello 记录
                    // 长度 fits u16 且不超 TLS 记录上限。
                    let take = rest.len().min(8 * 1024);
                    out.extend_from_slice(&obfs_tls_client_hello(
                        host,
                        &rest[..take],
                    ));
                    rest = &rest[take..];
                }
                // 后续 application data 记录，2048 分片
                // （与 obfs-local 一致）。
                for chunk in rest.chunks(2048) {
                    out.extend_from_slice(&[0x17, 0x03, 0x03]);
                    out.extend_from_slice(
                        &(chunk.len() as u16).to_be_bytes(),
                    );
                    out.extend_from_slice(chunk);
                }
            }
        }
    }

    fn decode(
        &mut self,
        wire: &mut Vec<u8>,
        plain: &mut Vec<u8>,
    ) -> Result<bool, String> {
        match self.mode {
            ObfsMode::Http { .. } => {
                if self.recv_ready {
                    if wire.is_empty() {
                        return Ok(false);
                    }
                    plain.extend_from_slice(wire);
                    wire.clear();
                    return Ok(true);
                }
                // 剥离首个 HTTP 响应头（到 \r\n\r\n 为止）。
                let end = wire
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|i| i + 4);
                match end {
                    Some(end) => {
                        wire.drain(..end);
                        self.recv_ready = true;
                        Ok(true)
                    }
                    None => {
                        if wire.len() > 16 * 1024 {
                            return Err(
                                "obfs http 响应头过长".into()
                            );
                        }
                        Ok(false)
                    }
                }
            }
            ObfsMode::Tls { .. } => {
                // TLS 记录流：ServerHello(0x16) 与 CCS(0x14)
                // 剥离，其后 Finished(0x16)/application
                // data(0x17) 记录载荷即数据。
                if wire.len() < 5 {
                    return Ok(false);
                }
                let len =
                    u16::from_be_bytes([wire[3], wire[4]]) as usize;
                if len > 18 * 1024 {
                    return Err(format!(
                        "obfs tls 记录过长：{len}"
                    ));
                }
                if wire.len() < 5 + len {
                    return Ok(false);
                }
                let record_type = wire[0];
                let payload: Vec<u8> =
                    wire.drain(..5 + len).skip(5).collect();
                match (self.tls_stage, record_type) {
                    (0, 0x16) => self.tls_stage = 1,
                    (1, 0x14) => {}
                    (1, 0x16) | (_, 0x17) => {
                        self.tls_stage = 2;
                        self.recv_ready = true;
                        plain.extend_from_slice(&payload);
                    }
                    (2, 0x16) => {
                        plain.extend_from_slice(&payload)
                    }
                    _ => {
                        return Err(format!(
                            "obfs tls 记录类型意外：{record_type:#04x}"
                        ));
                    }
                }
                Ok(true)
            }
        }
    }

    fn at_boundary(&self, wire_len: usize) -> bool {
        // http 未剥头就 EOF = 截断；tls 残留半个记录 = 截断；
        // 其余干净结束（服务端可能不发响应头直接关）。
        wire_len == 0 && (self.recv_ready || matches!(self.mode, ObfsMode::Tls { .. }) && self.tls_stage > 0)
    }
}

// MARK: v2ray-plugin Mux.Cool

/// Mux.Cool 单会话封装（session id=1）：首帧 New（目标
/// 127.0.0.1:0，服务端转发到 ss 后端不看目标），后续 Keep，
/// shutdown 发 End。帧格式：[2B meta len][meta][2B data
/// len][data]（option bit0 置位时带数据段）。
struct MuxState {
    sent_new: bool,
    ended: bool,
}

impl MuxState {
    fn new() -> Self {
        Self {
            sent_new: false,
            ended: false,
        }
    }
}

fn mux_frame(status: u8, data: Option<&[u8]>, out: &mut Vec<u8>) {
    mux_frame_sid(1, status, data, out);
}

impl PluginState for MuxState {
    fn encode(&mut self, data: &[u8], out: &mut Vec<u8>) {
        // 数据段长度 u16，分片封顶 16KB 守内存。
        for chunk in data.chunks(16 * 1024) {
            let status = if self.sent_new { 2 } else { 1 };
            self.sent_new = true;
            mux_frame(status, Some(chunk), out);
        }
    }

    fn finish(&mut self, out: &mut Vec<u8>) {
        if self.sent_new && !self.ended {
            self.ended = true;
            mux_frame(3, None, out);
        }
    }

    fn decode(
        &mut self,
        wire: &mut Vec<u8>,
        plain: &mut Vec<u8>,
    ) -> Result<bool, String> {
        if self.ended {
            wire.clear();
            return Ok(false);
        }
        if wire.len() < 2 {
            return Ok(false);
        }
        let meta_len =
            u16::from_be_bytes([wire[0], wire[1]]) as usize;
        if meta_len < 4 || meta_len > 1024 {
            return Err(format!(
                "v2ray mux meta 长度非法：{meta_len}"
            ));
        }
        if wire.len() < 2 + meta_len {
            return Ok(false);
        }
        let status = wire[2 + 2];
        let option = wire[2 + 3];
        let mut pos = 2 + meta_len;
        let mut data_len = 0usize;
        if option & 0x01 != 0 {
            if wire.len() < pos + 2 {
                return Ok(false);
            }
            data_len =
                u16::from_be_bytes([wire[pos], wire[pos + 1]])
                    as usize;
            pos += 2;
            if wire.len() < pos + data_len {
                return Ok(false);
            }
        }
        let payload: Vec<u8> =
            wire.drain(..pos + data_len).skip(pos).collect();
        match status {
            // New / Keep：数据交付；KeepAlive(4) 忽略。
            1 | 2 => plain.extend_from_slice(&payload),
            3 => self.ended = true,
            4 => {}
            other => {
                return Err(format!(
                    "v2ray mux status 未知：{other}"
                ));
            }
        }
        Ok(true)
    }

    fn at_boundary(&self, wire_len: usize) -> bool {
        wire_len == 0
    }

    fn finished(&self) -> bool {
        self.ended
    }
}


// MARK: v2ray-plugin mux>1 多路复用池（Mux.Cool 多会话）
//
// mux=N：最多 N 条 SS 连接共享一条 WebSocket，每条连接
// 一个 Mux.Cool session id，读方向由池 reader 任务解帧
// 按 sid 分发到有界通道（16 帧背压），写方向帧级互斥
// （单帧 ≤16KiB，慢会话只堵一帧时间）。池满时新建
// 一条 WS（每节点至多 8 个池，超限回退单会话直连）。
// underlying-proxy 前置时不入池（链路身份不在池键内，
// 避免串链），走原单会话路径。

const MUX_POOL_MAX_POOLS: usize = 8;
const MUX_SESSION_QUEUE: usize = 16;
const MUX_MAX_CAPACITY: usize = 256;

struct MuxPool {
    writer: tokio::sync::Mutex<
        tokio::io::WriteHalf<BoxStream>,
    >,
    sessions: Mutex<
        HashMap<
            u16,
            tokio::sync::mpsc::Sender<Result<bytes::Bytes, String>>,
        >,
    >,
    next_id: Mutex<u16>,
    capacity: usize,
    alive: std::sync::atomic::AtomicBool,
}

fn mux_pools(
) -> &'static Mutex<HashMap<String, Vec<std::sync::Arc<MuxPool>>>> {
    static POOLS: std::sync::OnceLock<
        Mutex<HashMap<String, Vec<std::sync::Arc<MuxPool>>>>,
    > = std::sync::OnceLock::new();
    POOLS.get_or_init(|| Mutex::new(HashMap::new()))
}

impl MuxPool {
    /// 预留一个会话槽；满/已死返回 None。
    fn reserve(
        self: &std::sync::Arc<Self>,
    ) -> Option<MuxSessionStream> {
        if !self.alive.load(Ordering::SeqCst) {
            return None;
        }
        let mut sessions = self.sessions.lock().unwrap();
        if sessions.len() >= self.capacity {
            return None;
        }
        let mut next = self.next_id.lock().unwrap();
        for _ in 0..u16::MAX {
            let sid = *next;
            *next = next.wrapping_add(1).max(1);
            if !sessions.contains_key(&sid) {
                let (tx, rx) =
                    tokio::sync::mpsc::channel(MUX_SESSION_QUEUE);
                sessions.insert(sid, tx);
                return Some(MuxSessionStream {
                    pool: self.clone(),
                    sid,
                    rx,
                    read_buf: bytes::Bytes::new(),
                    read_pos: 0,
                    sent_new: false,
                    ended: false,
                    write_fut: None,
                    write_len: 0,
                    shutdown_fut: None,
                });
            }
        }
        None
    }

    async fn write_frames(
        &self,
        frames: &[u8],
    ) -> Result<(), String> {
        use tokio::io::AsyncWriteExt as _;
        let mut writer = self.writer.lock().await;
        tokio::time::timeout(
            crate::tls_client::IO_TIMEOUT,
            writer.write_all(frames),
        )
        .await
        .map_err(|_| "v2ray mux 发送超时".to_string())?
        .map_err(|e| format!("v2ray mux 发送失败：{e}"))
    }
}

/// 解析一帧 Mux.Cool（不消费）：返回
/// (sid, status, payload 区间, 消费字节)；不完整 Ok(None)。
fn mux_try_parse(
    wire: &[u8],
) -> Result<Option<(u16, u8, std::ops::Range<usize>, usize)>, String> {
    if wire.len() < 2 {
        return Ok(None);
    }
    let meta_len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
    if !(4..=1024).contains(&meta_len) {
        return Err(format!("v2ray mux meta 长度非法：{meta_len}"));
    }
    if wire.len() < 2 + meta_len {
        return Ok(None);
    }
    let sid = u16::from_be_bytes([wire[2], wire[3]]);
    let status = wire[4];
    let option = wire[5];
    let mut pos = 2 + meta_len;
    let mut data_len = 0usize;
    if option & 0x01 != 0 {
        if wire.len() < pos + 2 {
            return Ok(None);
        }
        data_len =
            u16::from_be_bytes([wire[pos], wire[pos + 1]]) as usize;
        pos += 2;
        if wire.len() < pos + data_len {
            return Ok(None);
        }
    }
    Ok(Some((sid, status, pos..pos + data_len, pos + data_len)))
}

fn mux_frame_sid(
    sid: u16,
    status: u8,
    data: Option<&[u8]>,
    out: &mut Vec<u8>,
) {
    let mut meta = vec![
        (sid >> 8) as u8,
        sid as u8,
        status,
        if data.is_some() { 1 } else { 0 },
    ];
    if status == 1 {
        meta.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 127, 0, 0, 1]);
    }
    out.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    out.extend_from_slice(&meta);
    if let Some(data) = data {
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
}

/// 池 reader：解帧分发；EOF/错误时关闭全部会话并摘池。
async fn mux_pool_reader(
    pool: std::sync::Arc<MuxPool>,
    key: String,
    mut reader: tokio::io::ReadHalf<BoxStream>,
) {
    use tokio::io::AsyncReadExt as _;
    let mut buf: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let mut chunk = [0u8; 16 * 1024];
    let mut failure: Option<String> = None;
    'outer: loop {
        // 先解已有缓冲的全部完整帧。
        loop {
            match mux_try_parse(&buf[pos..]) {
                Ok(Some((sid, status, range, consumed))) => {
                    let payload = bytes::Bytes::copy_from_slice(
                        &buf[pos + range.start..pos + range.end],
                    );
                    pos += consumed;
                    match status {
                        1 | 2 => {
                            let tx = pool
                                .sessions
                                .lock()
                                .unwrap()
                                .get(&sid)
                                .cloned();
                            if let Some(tx) = tx {
                                // 有界通道满则在此背压整条 WS
                                // （mux 头阻塞的固有语义）。
                                if tx.send(Ok(payload)).await.is_err() {
                                    pool.sessions
                                        .lock()
                                        .unwrap()
                                        .remove(&sid);
                                }
                            }
                        }
                        3 => {
                            pool.sessions.lock().unwrap().remove(&sid);
                        }
                        4 => {}
                        other => {
                            failure = Some(format!(
                                "v2ray mux status 未知：{other}"
                            ));
                            break 'outer;
                        }
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    failure = Some(e);
                    break 'outer;
                }
            }
        }
        if pos > 0 && pos * 2 >= buf.len() {
            buf.drain(..pos);
            pos = 0;
        }
        if buf.len() - pos > 128 * 1024 {
            failure = Some("v2ray mux 未完整帧过大".into());
            break;
        }
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) => {
                failure = Some(format!("v2ray mux 读取失败：{e}"));
                break;
            }
        }
    }
    pool.alive.store(false, Ordering::SeqCst);
    let sessions: Vec<_> =
        pool.sessions.lock().unwrap().drain().collect();
    if let Some(err) = failure {
        for (_, tx) in sessions {
            let _ = tx.try_send(Err(err.clone()));
        }
    }
    // 摘池（Arc 身份比对，避免误删后建的池）。
    let mut pools = mux_pools().lock().unwrap();
    if let Some(list) = pools.get_mut(&key) {
        list.retain(|p| !std::sync::Arc::ptr_eq(p, &pool));
        if list.is_empty() {
            pools.remove(&key);
        }
    }
}

/// 取得一条 mux 会话流：优先复用未满池，否则新建 WS
/// 入池；池数超限返回 Ok(None) 由调用方回退单会话。
async fn acquire_mux_session(
    cfg: &NodeConfig,
    tls: bool,
    host: &str,
    path: &str,
    mux: usize,
) -> Result<Option<MuxSessionStream>, String> {
    let key = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        cfg.host,
        cfg.port,
        tls,
        host,
        path,
        cfg.skip_cert_verify,
        cfg.shadow_tls_password,
        cfg.shadow_tls_sni,
        cfg.shadow_tls_version
    );
    {
        let mut pools = mux_pools().lock().unwrap();
        if let Some(list) = pools.get_mut(&key) {
            list.retain(|p| p.alive.load(Ordering::SeqCst));
            for pool in list.iter() {
                if let Some(stream) = pool.reserve() {
                    return Ok(Some(stream));
                }
            }
            if list.len() >= MUX_POOL_MAX_POOLS {
                return Ok(None);
            }
        }
    }
    // 新建 WS（与单会话路径同一握手）。
    let raw = crate::chain::dial_tcp(cfg, &cfg.host, cfg.port).await?;
    let stream: BoxStream = if tls {
        let opts = crate::tls_client::TlsOptions {
            skip_cert_verify: cfg.skip_cert_verify,
            pin_sha256: None,
            cert_der: None,
            alpn: vec![b"http/1.1".to_vec()],
            client_random: None,
            ..Default::default()
        };
        Box::pin(crate::tls_client::tls_wrap(raw, host, &opts).await?)
    } else {
        raw
    };
    let ws =
        crate::trojan_vmess::ws_connect(stream, host, path).await?;
    let (reader, writer) = tokio::io::split(ws);
    let pool = std::sync::Arc::new(MuxPool {
        writer: tokio::sync::Mutex::new(writer),
        sessions: Mutex::new(HashMap::new()),
        next_id: Mutex::new(1),
        capacity: mux.clamp(2, MUX_MAX_CAPACITY),
        alive: std::sync::atomic::AtomicBool::new(true),
    });
    let stream = pool.reserve();
    {
        let mut pools = mux_pools().lock().unwrap();
        pools.entry(key.clone()).or_default().push(pool.clone());
    }
    tokio::spawn(mux_pool_reader(pool, key, reader));
    Ok(stream)
}

type MuxBoxFuture<T> =
    Pin<Box<dyn std::future::Future<Output = T> + Send>>;

/// 一条 mux 会话的字节流（AsyncRead/Write）。
struct MuxSessionStream {
    pool: std::sync::Arc<MuxPool>,
    sid: u16,
    rx: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, String>>,
    read_buf: bytes::Bytes,
    read_pos: usize,
    sent_new: bool,
    ended: bool,
    write_fut: Option<MuxBoxFuture<Result<(), String>>>,
    write_len: usize,
    shutdown_fut: Option<MuxBoxFuture<()>>,
}

impl MuxSessionStream {
    fn encode_write(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 64);
        for chunk in data.chunks(16 * 1024) {
            let status = if self.sent_new { 2 } else { 1 };
            self.sent_new = true;
            mux_frame_sid(self.sid, status, Some(chunk), &mut out);
        }
        out
    }
}

impl Drop for MuxSessionStream {
    fn drop(&mut self) {
        self.pool.sessions.lock().unwrap().remove(&self.sid);
        if self.sent_new && !self.ended {
            // 尽力发 End 释放服务端会话（无 runtime 时跳过，
            // 服务端随 WS 关闭回收）。
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let pool = self.pool.clone();
                let sid = self.sid;
                handle.spawn(async move {
                    let mut frame = Vec::new();
                    mux_frame_sid(sid, 3, None, &mut frame);
                    let _ = pool.write_frames(&frame).await;
                });
            }
        }
    }
}

impl AsyncRead for MuxSessionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let n = (self.read_buf.len() - self.read_pos)
                .min(buf.remaining());
            buf.put_slice(
                &self.read_buf[self.read_pos..self.read_pos + n],
            );
            self.read_pos += n;
            if self.read_pos == self.read_buf.len() {
                self.read_buf = bytes::Bytes::new();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(
                std::io::Error::new(std::io::ErrorKind::Other, e),
            )),
            Poll::Ready(Some(Ok(data))) => {
                if data.is_empty() {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.read_buf = data;
                self.read_pos = 0;
                self.poll_read(cx, buf)
            }
        }
    }
}

impl AsyncWrite for MuxSessionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.ended {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "v2ray mux 会话已结束",
            )));
        }
        if self.write_fut.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(32 * 1024);
            let frames = self.encode_write(&buf[..take]);
            self.write_len = take;
            let pool = self.pool.clone();
            self.write_fut = Some(Box::pin(async move {
                pool.write_frames(&frames).await
            }));
        }
        let fut = self.write_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                self.write_fut = None;
                Poll::Ready(Ok(self.write_len))
            }
            Poll::Ready(Err(e)) => {
                self.write_fut = None;
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    e,
                )))
            }
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.write_fut.is_some() {
            let fut = self.write_fut.as_mut().unwrap();
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(_) => self.write_fut = None,
            }
        }
        if self.shutdown_fut.is_none() {
            if !self.sent_new || self.ended {
                self.ended = true;
                return Poll::Ready(Ok(()));
            }
            self.ended = true;
            let pool = self.pool.clone();
            let sid = self.sid;
            self.shutdown_fut = Some(Box::pin(async move {
                let mut frame = Vec::new();
                mux_frame_sid(sid, 3, None, &mut frame);
                let _ = pool.write_frames(&frame).await;
            }));
        }
        let fut = self.shutdown_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => {
                self.shutdown_fut = None;
                Poll::Ready(Ok(()))
            }
        }
    }
}

// MARK: - UDP 编解码

/// 滑动窗口重放过滤（WireGuard 风格，窗口 1024 个 packet ID）。
struct ReplayWindow {
    highest: Option<u64>,
    seen: HashSet<u64>,
}

impl ReplayWindow {
    const WINDOW_SIZE: u64 = 1024;

    fn new() -> Self {
        Self {
            highest: None,
            seen: HashSet::new(),
        }
    }

    /// 返回是否接受（未见过且在窗口内）；接受时记录。
    fn check_and_record(&mut self, packet_id: u64) -> bool {
        let Some(highest) = self.highest else {
            self.highest = Some(packet_id);
            self.seen.insert(packet_id);
            return true;
        };
        if packet_id > highest {
            self.highest = Some(packet_id);
            self.seen.insert(packet_id);
            if packet_id >= Self::WINDOW_SIZE {
                let floor = packet_id - Self::WINDOW_SIZE;
                self.seen.retain(|&id| id > floor);
            }
            return true;
        }
        if highest - packet_id >= Self::WINDOW_SIZE {
            return false;
        }
        self.seen.insert(packet_id)
    }
}

fn udp_post_transform(
    transform: Option<&std::sync::Mutex<BoxPlainTransform>>,
    plain: Vec<u8>,
) -> Result<Vec<u8>, String> {
    match transform {
        Some(transform) => transform
            .lock()
            .map_err(|_| "ss UDP 变换锁中毒".to_string())?
            .udp_post_decrypt(&plain),
        None => Ok(plain),
    }
}

enum UdpInner {
    Aead {
        method: Method,
        master_key: Vec<u8>,
    },
    Ss2022 {
        method: Method,
        chain: Vec<Vec<u8>>,
        client_session_id: [u8; 8],
        next_packet_id: AtomicU64,
        /// 服务端会话重放窗口：session ID -> 窗口。会话数
        /// 上限 64，超限清空（防伪造 session ID 撑爆内存；
        /// 代价是旧会话重放窗口重置，服务端会话轮换时本就
        /// 产生新 session ID）。
        server_windows: Mutex<HashMap<[u8; 8], ReplayWindow>>,
    },
    Legacy {
        spec: LegacySpec,
        key: Vec<u8>,
    },
}

impl UdpInner {
    fn from_prepared(prepared: &Prepared) -> Self {
        match prepared {
            Prepared::Aead { method, master_key } => UdpInner::Aead {
                method: *method,
                master_key: master_key.clone(),
            },
            Prepared::Ss2022 { method, chain } => {
                let mut client_session_id = [0u8; 8];
                client_session_id
                    .copy_from_slice(&crate::random_bytes(8));
                UdpInner::Ss2022 {
                    method: *method,
                    chain: chain.clone(),
                    client_session_id,
                    next_packet_id: AtomicU64::new(0),
                    server_windows: Mutex::new(HashMap::new()),
                }
            }
            Prepared::Legacy { spec, key } => UdpInner::Legacy {
                spec: *spec,
                key: key.clone(),
            },
        }
    }

    fn encode(
        &self,
        address_header: &[u8],
        payload: &[u8],
        transform: Option<&std::sync::Mutex<BoxPlainTransform>>,
    ) -> Result<Vec<u8>, String> {
        // 明文变换（SSR UDP）：地址头+载荷整体变换后加密；
        // SS2022 已在 open 阶段拒绝组合，此处不处理。
        let transformed;
        let (address_header, payload) = match transform {
            Some(transform) => {
                let mut plain = address_header.to_vec();
                plain.extend_from_slice(payload);
                transformed = transform
                    .lock()
                    .map_err(|_| "ss UDP 变换锁中毒".to_string())?
                    .udp_pre_encrypt(&plain)?;
                (&[][..], &transformed[..])
            }
            None => (address_header, payload),
        };
        match self {
            UdpInner::Aead { method, master_key } => {
                let salt = crate::random_bytes(method.key_len);
                let subkey = hkdf_sha1_subkey(
                    master_key,
                    &salt,
                    method.key_len,
                );
                let mut plain = address_header.to_vec();
                plain.extend_from_slice(payload);
                let sealed = aead_seal(
                    method.cipher,
                    &subkey,
                    &nonce_bytes(0),
                    &plain,
                )?;
                let mut packet = salt;
                packet.extend_from_slice(&sealed);
                Ok(packet)
            }
            UdpInner::Ss2022 {
                method,
                chain,
                client_session_id,
                next_packet_id,
                ..
            } => {
                let packet_id =
                    next_packet_id.fetch_add(1, Ordering::Relaxed);
                // 主头：type=0 + timestamp + padding 长度 0 +
                // 地址头。
                let mut main_header = vec![0u8];
                main_header
                    .extend_from_slice(&now_secs().to_be_bytes());
                main_header.extend_from_slice(&[0, 0]);
                main_header.extend_from_slice(address_header);
                let upsk = chain.last().expect("psk chain");
                if method.cipher == CipherKind::ChaCha {
                    let mut body = client_session_id.to_vec();
                    body.extend_from_slice(&packet_id.to_be_bytes());
                    body.extend_from_slice(&main_header);
                    body.extend_from_slice(payload);
                    let mut nonce = [0u8; 24];
                    nonce.copy_from_slice(&crate::random_bytes(24));
                    let sealed = xchacha_seal(upsk, &nonce, &body)?;
                    let mut packet = nonce.to_vec();
                    packet.extend_from_slice(&sealed);
                    return Ok(packet);
                }
                let mut separate_plain = [0u8; 16];
                separate_plain[..8]
                    .copy_from_slice(client_session_id);
                separate_plain[8..]
                    .copy_from_slice(&packet_id.to_be_bytes());
                // SIP023：separate header 以首个 iPSK 加密（无
                // iPSK 时即 uPSK），identity headers 位于其与
                // body 之间；body 以 uPSK 派生子密钥加密，
                // nonce = separate header 明文 [4..16]。
                let separate_encrypted =
                    aes_block_encrypt(&chain[0], &separate_plain);
                let subkey = ss2022_session_subkey(
                    upsk,
                    client_session_id,
                    method.key_len,
                );
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&separate_plain[4..16]);
                let mut plain = main_header;
                plain.extend_from_slice(payload);
                let sealed =
                    aead_seal(method.cipher, &subkey, &nonce, &plain)?;
                let mut packet = separate_encrypted.to_vec();
                packet.extend(udp_identity_headers(
                    chain,
                    &separate_plain,
                ));
                packet.extend_from_slice(&sealed);
                Ok(packet)
            }
            UdpInner::Legacy { spec, key } => {
                let iv = crate::random_bytes(spec.iv_len);
                let mut cipher =
                    LegacyCipher::new(*spec, key.clone(), iv.clone());
                let mut plain = address_header.to_vec();
                plain.extend_from_slice(payload);
                let mut packet = iv;
                packet.extend(cipher.process(&plain, true));
                Ok(packet)
            }
        }
    }

    fn decode(
        &self,
        datagram: &[u8],
        transform: Option<&std::sync::Mutex<BoxPlainTransform>>,
    ) -> Result<(String, u16, Vec<u8>), String> {
        match self {
            UdpInner::Aead { method, master_key } => {
                if datagram.len() <= method.key_len + TAG_LEN {
                    return Err(format!(
                        "ss UDP 响应过短：{} 字节",
                        datagram.len()
                    ));
                }
                let (salt, sealed) =
                    datagram.split_at(method.key_len);
                let subkey = hkdf_sha1_subkey(
                    master_key,
                    salt,
                    method.key_len,
                );
                let plain = aead_open(
                    method.cipher,
                    &subkey,
                    &nonce_bytes(0),
                    sealed,
                    "UDP 响应",
                )?;
                let plain = udp_post_transform(transform, plain)?;
                let (host, port, consumed) = decode_address(&plain)?;
                Ok((host, port, plain[consumed..].to_vec()))
            }
            UdpInner::Ss2022 {
                method,
                chain,
                client_session_id,
                server_windows,
                ..
            } => {
                let upsk = chain.last().expect("psk chain");
                let (server_session_id, packet_id, main_header) =
                    if method.cipher == CipherKind::ChaCha {
                        if datagram.len() <= 24 + TAG_LEN {
                            return Err(format!(
                                "ss 2022 UDP 响应过短：{} 字节",
                                datagram.len()
                            ));
                        }
                        let mut nonce = [0u8; 24];
                        nonce.copy_from_slice(&datagram[..24]);
                        let body = xchacha_open(
                            upsk,
                            &nonce,
                            &datagram[24..],
                        )?;
                        if body.len() < 16 {
                            return Err(
                                "ss 2022 UDP 响应 body 过短".into()
                            );
                        }
                        let mut session = [0u8; 8];
                        session.copy_from_slice(&body[..8]);
                        let packet_id = u64::from_be_bytes(
                            body[8..16].try_into().expect("8 bytes"),
                        );
                        (session, packet_id, body[16..].to_vec())
                    } else {
                        if datagram.len() <= 16 + TAG_LEN {
                            return Err(format!(
                                "ss 2022 UDP 响应过短：{} 字节",
                                datagram.len()
                            ));
                        }
                        // 服务端 separate header 以 uPSK 加密
                        // （SIP023 响应侧无 identity headers）。
                        let mut separate_encrypted = [0u8; 16];
                        separate_encrypted
                            .copy_from_slice(&datagram[..16]);
                        let separate_plain =
                            aes_block_decrypt(upsk, &separate_encrypted);
                        let mut session = [0u8; 8];
                        session.copy_from_slice(&separate_plain[..8]);
                        let packet_id = u64::from_be_bytes(
                            separate_plain[8..16]
                                .try_into()
                                .expect("8 bytes"),
                        );
                        let subkey = ss2022_session_subkey(
                            upsk,
                            &session,
                            method.key_len,
                        );
                        let mut nonce = [0u8; 12];
                        nonce.copy_from_slice(&separate_plain[4..16]);
                        let main_header = aead_open(
                            method.cipher,
                            &subkey,
                            &nonce,
                            &datagram[16..],
                            "2022 UDP 响应",
                        )?;
                        (session, packet_id, main_header)
                    };
                // 主头：type(1) + timestamp(8) + client session
                // ID(8) + padding 长度(2) + padding + 地址头 +
                // 载荷。
                if main_header.len() < 1 + 8 + 8 + 2 {
                    return Err("ss 2022 UDP 响应主头过短".into());
                }
                if main_header[0] != 1 {
                    return Err(format!(
                        "ss 2022 UDP 响应 type 不符：{}",
                        main_header[0]
                    ));
                }
                validate_timestamp(&main_header[1..9], now_secs())?;
                if main_header[9..17] != client_session_id[..] {
                    return Err(
                        "ss 2022 UDP 响应 client session ID 回显不符"
                            .into(),
                    );
                }
                let padding_len = u16::from_be_bytes([
                    main_header[17],
                    main_header[18],
                ]) as usize;
                if padding_len > MAX_PADDING
                    || main_header.len() < 19 + padding_len
                {
                    return Err(format!(
                        "ss 2022 UDP 响应 padding 长度非法：{padding_len}"
                    ));
                }
                let rest = &main_header[19 + padding_len..];
                let (host, port, consumed) = decode_address(rest)?;
                // 全部校验通过后才更新重放窗口（规范要求）。
                {
                    let mut windows =
                        server_windows.lock().expect("replay lock");
                    if !windows.contains_key(&server_session_id)
                        && windows.len() >= 64
                    {
                        windows.clear();
                    }
                    let window = windows
                        .entry(server_session_id)
                        .or_insert_with(ReplayWindow::new);
                    if !window.check_and_record(packet_id) {
                        return Err(format!(
                            "ss 2022 UDP 响应 packet ID 重放或超出窗口：\
                             {packet_id}"
                        ));
                    }
                }
                Ok((host, port, rest[consumed..].to_vec()))
            }
            UdpInner::Legacy { spec, key } => {
                if datagram.len() <= spec.iv_len {
                    return Err(format!(
                        "ss UDP 响应过短：{} 字节",
                        datagram.len()
                    ));
                }
                let (iv, encrypted) = datagram.split_at(spec.iv_len);
                let mut cipher = LegacyCipher::new(
                    *spec,
                    key.clone(),
                    iv.to_vec(),
                );
                let plain = cipher.process(encrypted, false);
                let plain = udp_post_transform(transform, plain)?;
                let (host, port, consumed) = decode_address(&plain)?;
                Ok((host, port, plain[consumed..].to_vec()))
            }
        }
    }
}

// MARK: - 测试

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn ss_cfg(method: &str, password: &str) -> SsConfig {
        SsConfig {
            method: method.into(),
            password: password.into(),
            plugin: String::new(),
            plugin_opts: String::new(),
        }
    }

    fn node_cfg(port: u16) -> NodeConfig {
        let mut cfg = NodeConfig::default();
        cfg.host = "127.0.0.1".into();
        cfg.port = port;
        cfg
    }

    // MARK: 密码原语向量

    #[test]
    fn md5_sha1_vectors() {
        assert_eq!(
            hex(&md5(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hex(&md5(b"")),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        // 跨分组（>55 字节触发双块填充）。
        assert_eq!(
            hex(&md5(
                b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            )),
            "cb838c0b6221441c539e190be8b0b21b"
        );
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
    }

    #[test]
    fn evp_and_hkdf_vectors() {
        // EVP_BytesToKey("password")：MD5 链拼接截断。
        assert_eq!(
            hex(&evp_bytes_to_key(b"password", 32)),
            "5f4dcc3b5aa765d61d8327deb882cf99\
             2b95990a9151374abd8ff8c5a7a0fe08"
        );
        assert_eq!(
            hex(&evp_bytes_to_key(b"password", 16)),
            "5f4dcc3b5aa765d61d8327deb882cf99"
        );
        // HKDF-SHA1 子密钥：master=EVP("password",32)，
        // salt=0..32，info="ss-subkey"。
        let master = evp_bytes_to_key(b"password", 32);
        let salt: Vec<u8> = (0..32).collect();
        assert_eq!(
            hex(&hkdf_sha1_subkey(&master, &salt, 32)),
            "ee187aed3f87574907a39db98606f60a\
             526114831288097cac66054b33a9464f"
        );
        let master16 = evp_bytes_to_key(b"password", 16);
        let salt16: Vec<u8> = (0..16).collect();
        assert_eq!(
            hex(&hkdf_sha1_subkey(&master16, &salt16, 16)),
            "ed2a618d9490d1701de885d82aa80616"
        );
    }

    #[test]
    fn blake3_vectors() {
        assert_eq!(
            hex(&blake3::hash(b"", 32)),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hex(&blake3::hash(b"abc", 32)),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        assert_eq!(
            hex(&blake3::hash(&[0, 1, 2], 32)),
            "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f"
        );
        // 多 chunk 树形合并（官方向量输入模式 i % 251）。
        let pattern2049: Vec<u8> =
            (0..2049).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            hex(&blake3::hash(&pattern2049, 32)),
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"
        );
        let pattern1025: Vec<u8> =
            (0..1025).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            hex(&blake3::hash(&pattern1025, 32)),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
        );
        // derive_key 模式。
        assert_eq!(
            hex(&blake3::derive_key("hashandcipher 2026 demo", b"abc", 32)),
            "45cb405836ce1e1dbbf591b1fec1dceedfe9993494575140b0a5a9eac6cb47c5"
        );
        // SS2022 会话子密钥：PSK=0..16、salt=16..32。
        let psk: Vec<u8> = (0..16).collect();
        let salt: Vec<u8> = (16..32).collect();
        assert_eq!(
            hex(&ss2022_session_subkey(&psk, &salt, 32)),
            "bc32fb8d5205f7b84f9691dfb9f04ff344ce477c416be1d79c419b9e2c04c3e9"
        );
    }

    #[test]
    fn aes_block_vectors() {
        let plain: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        let key128: Vec<u8> = (0..16).collect();
        let cipher128 = aes_block_encrypt(&key128, &plain);
        assert_eq!(hex(&cipher128), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(aes_block_decrypt(&key128, &cipher128), plain);
        let key256: Vec<u8> = (0..32).collect();
        let cipher256 = aes_block_encrypt(&key256, &plain);
        assert_eq!(hex(&cipher256), "8ea2b7ca516745bfeafc49904b496089");
        assert_eq!(aes_block_decrypt(&key256, &cipher256), plain);
        let key192: Vec<u8> = (0..24).collect();
        let cipher192 = aes_block_encrypt(&key192, &plain);
        assert_eq!(hex(&cipher192), "dda97ca4864cdfe06eaf70a0ec0d7191");
        assert_eq!(aes_block_decrypt(&key192, &cipher192), plain);
    }


    #[test]
    fn aes_gcm_manual_matches_crate() {
        // 自研 AES-GCM（aes-192-gcm 路径）以 128/256 密钥与
        // aes-gcm crate 交叉验证，含空明文与非整块明文。
        for (cipher, key_len) in
            [(CipherKind::Aes128, 16), (CipherKind::Aes256, 32)]
        {
            let key: Vec<u8> = (0..key_len as u8).collect();
            let nonce = nonce_bytes(7);
            for plaintext in [&b""[..], b"hello", &[0xABu8; 100][..]] {
                let via_crate =
                    aead_seal(cipher, &key, &nonce, plaintext).unwrap();
                let manual =
                    aes_gcm_seal_manual(&key, &nonce, plaintext);
                assert_eq!(via_crate, manual);
                assert_eq!(
                    aes_gcm_open_manual(&key, &nonce, &via_crate, "t")
                        .unwrap(),
                    plaintext
                );
            }
        }
        // 192 密钥自洽 + 篡改检测。
        let key192: Vec<u8> = (0..24).collect();
        let sealed =
            aead_seal(CipherKind::Aes192, &key192, &nonce_bytes(0), b"ping")
                .unwrap();
        assert_eq!(
            aead_open(CipherKind::Aes192, &key192, &nonce_bytes(0), &sealed, "t")
                .unwrap(),
            b"ping"
        );
        let mut tampered = sealed.clone();
        tampered[0] ^= 1;
        assert!(aead_open(
            CipherKind::Aes192,
            &key192,
            &nonce_bytes(0),
            &tampered,
            "t"
        )
        .is_err());
    }

    #[test]
    fn base64_and_address() {
        assert_eq!(
            base64_decode("AAECAwQFBgcICQoLDA0ODw==").unwrap(),
            (0..16).collect::<Vec<u8>>()
        );
        // 无 padding / URL-safe。
        assert_eq!(
            base64_decode("AAECAwQFBgcICQoLDA0ODw").unwrap(),
            (0..16).collect::<Vec<u8>>()
        );
        assert!(base64_decode("A").is_err());
        assert!(base64_decode("AB*=").is_err());

        let v4 = encode_address("127.0.0.1", 443).unwrap();
        assert_eq!(v4, vec![1, 127, 0, 0, 1, 0x01, 0xBB]);
        let (host, port, used) = decode_address(&v4).unwrap();
        assert_eq!((host.as_str(), port, used), ("127.0.0.1", 443, 7));

        let domain = encode_address("example.com", 53).unwrap();
        assert_eq!(domain[0], 3);
        assert_eq!(domain[1], 11);
        let (host, port, used) = decode_address(&domain).unwrap();
        assert_eq!(
            (host.as_str(), port, used),
            ("example.com", 53, domain.len())
        );

        let v6 = encode_address("[::1]", 8388).unwrap();
        assert_eq!(v6[0], 4);
        let (host, port, used) = decode_address(&v6).unwrap();
        assert_eq!((host.as_str(), port, used), ("::1", 8388, 19));

        assert!(encode_address("", 80).is_err());
        assert!(decode_address(&[9, 1, 2]).is_err());
        assert!(decode_address(&[3, 5, b'a']).is_err());
    }

    #[test]
    fn plugin_parse_variants() {
        let mut cfg = ss_cfg("aes-256-gcm", "pw");
        // 无插件。
        assert!(parse_plugin(&cfg, "h").unwrap().is_none());
        // plugin 值带参数 + 转义分号。
        cfg.plugin = "obfs-local;obfs=tls;obfs-host=example.com".into();
        assert!(matches!(
            parse_plugin(&cfg, "h").unwrap(),
            Some(SsPlugin::ObfsTls { host }) if host == "example.com"
        ));
        // v2ray tls flag + mux 任意值。
        cfg.plugin = "v2ray-plugin".into();
        cfg.plugin_opts = "tls;host=example.com;path=/ws;mux=4".into();
        assert!(matches!(
            parse_plugin(&cfg, "h").unwrap(),
            Some(SsPlugin::V2rayWs { tls: true, path, .. })
                if path == "/ws"
        ));
        // mode=quic 明确报错；只有 opts 无名报错。
        cfg.plugin_opts = "mode=quic".into();
        assert!(parse_plugin(&cfg, "h").is_err());
        cfg.plugin = String::new();
        assert!(parse_plugin(&cfg, "h").is_err());
    }

    #[test]
    fn plugin_obfs_http_codec() {
        let mut state = ObfsState::new(ObfsMode::Http {
            host: "example.com".into(),
            uri: "/".into(),
        });
        let mut out = Vec::new();
        state.encode(b"hello", &mut out);
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("GET / HTTP/1.1\r\nHost: example.com\r\n"));
        assert!(text.contains("Content-Length: 5\r\n\r\nhello"));
        // 第二次写裸字节。
        let mut out2 = Vec::new();
        state.encode(b"world", &mut out2);
        assert_eq!(out2, b"world");
        // 响应头剥离（分片到达）。
        let mut wire =
            b"HTTP/1.1 101 Switching Protocols\r\nServer: nginx\r\n\r"
                .to_vec();
        let mut plain = Vec::new();
        assert!(!state.decode(&mut wire, &mut plain).unwrap());
        wire.extend_from_slice(b"\nDATA");
        assert!(state.decode(&mut wire, &mut plain).unwrap());
        assert!(state.decode(&mut wire, &mut plain).unwrap());
        assert_eq!(plain, b"DATA");
    }

    #[test]
    fn plugin_obfs_tls_codec() {
        let mut state = ObfsState::new(ObfsMode::Tls {
            host: "example.com".into(),
        });
        let mut out = Vec::new();
        state.encode(b"first-payload", &mut out);
        // ClientHello 记录，ticket 扩展含载荷，SNI 含域名。
        assert_eq!(&out[..3], &[0x16, 0x03, 0x01]);
        let record_len =
            u16::from_be_bytes([out[3], out[4]]) as usize;
        assert_eq!(out.len(), 5 + record_len);
        assert!(out
            .windows(b"first-payload".len())
            .any(|w| w == b"first-payload"));
        assert!(out
            .windows(b"example.com".len())
            .any(|w| w == b"example.com"));
        // 后续 appdata 记录。
        let mut out2 = Vec::new();
        state.encode(b"second", &mut out2);
        assert_eq!(&out2[..5], &[0x17, 0x03, 0x03, 0x00, 0x06]);
        assert_eq!(&out2[5..], b"second");
        // 服务端首飞：ServerHello + CCS + Finished(载荷) +
        // appdata，逐记录解码。
        let mut wire = Vec::new();
        wire.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x04, 2, 0, 0, 0]);
        wire.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 1]);
        wire.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x03]);
        wire.extend_from_slice(b"abc");
        wire.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x02]);
        wire.extend_from_slice(b"de");
        let mut plain = Vec::new();
        while state.decode(&mut wire, &mut plain).unwrap() {}
        assert_eq!(plain, b"abcde");
    }

    #[test]
    fn plugin_mux_codec() {
        let mut state = MuxState::new();
        let mut out = Vec::new();
        state.encode(b"hello", &mut out);
        // New 帧：meta len 12，session 1，status 1，option 1，
        // tcp 127.0.0.1:0，data len 5。
        assert_eq!(
            &out[..16],
            &[
                0x00, 0x0c, 0x00, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00,
                0x01, 127, 0, 0, 1, 0x00, 0x05
            ]
        );
        assert_eq!(&out[16..], b"hello");
        let mut out2 = Vec::new();
        state.encode(b"world", &mut out2);
        assert_eq!(&out2[..8], &[0, 4, 0, 1, 2, 1, 0, 5]);
        let mut fin = Vec::new();
        state.finish(&mut fin);
        assert_eq!(fin, vec![0, 4, 0, 1, 3, 0]);
        // 解码 Keep + End（分片到达）。
        let mut recv = MuxState::new();
        let mut wire = out2.clone();
        wire.extend_from_slice(&[0, 4, 0, 1, 3, 0]);
        let mut plain = Vec::new();
        let mut partial = wire[..3].to_vec();
        assert!(!recv.decode(&mut partial, &mut plain).unwrap());
        let mut wire = wire;
        while recv.decode(&mut wire, &mut plain).unwrap() {}
        assert_eq!(plain, b"world");
        assert!(recv.finished());
    }


    /// mux>1 池回环：两条会话共享一条 WS（服务端只
    /// accept 一次），交错收发按 sid 分发不串话；关一条
    /// 后另一条仍可用。
    #[tokio::test]
    async fn v2ray_mux_pool_shares_one_websocket() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            // WS 升级握手：读头、算 accept、回 101。
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            let key = text
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| value.trim().to_string())
                })
                .unwrap();
            let digest = ring::digest::digest(
                &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
                format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
                    .as_bytes(),
            );
            let accept = crate::snell::base64_encode(digest.as_ref());
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\nConnection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            // 帧循环：WS 解帧 -> mux 解帧 -> 同 sid 回显
            // （payload 前缀 sid 字节便于断言分发）。
            let mut ws = crate::proto_ext::WsFrameDecoder::new();
            let mut mux_buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                for payload in ws.feed(&chunk[..n]).unwrap() {
                    mux_buf.extend_from_slice(&payload);
                }
                loop {
                    let Some((sid, status, range, consumed)) =
                        mux_try_parse(&mux_buf).unwrap()
                    else {
                        break;
                    };
                    let data = mux_buf[range].to_vec();
                    mux_buf.drain(..consumed);
                    if status == 1 || status == 2 {
                        let mut reply = vec![sid as u8];
                        reply.extend_from_slice(&data);
                        let mut frame = Vec::new();
                        mux_frame_sid(sid, 2, Some(&reply), &mut frame);
                        // 服务端 WS 帧不掩码：手写 binary 帧。
                        let mut out = vec![0x82u8];
                        if frame.len() < 126 {
                            out.push(frame.len() as u8);
                        } else {
                            out.push(126);
                            out.extend_from_slice(
                                &(frame.len() as u16).to_be_bytes(),
                            );
                        }
                        out.extend_from_slice(&frame);
                        if stream.write_all(&out).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        let mut cfg = NodeConfig::default();
        cfg.host = "127.0.0.1".into();
        cfg.port = port;
        let mut a = acquire_mux_session(&cfg, false, "example.com", "/ws", 4)
            .await
            .unwrap()
            .unwrap();
        let mut b = acquire_mux_session(&cfg, false, "example.com", "/ws", 4)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(a.sid, b.sid);
        a.write_all(b"alpha").await.unwrap();
        b.write_all(b"beta").await.unwrap();
        let mut buf = [0u8; 6];
        a.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf[1..], b"alpha");
        assert_eq!(buf[0], a.sid as u8);
        let mut buf = [0u8; 5];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf[1..], b"beta");
        assert_eq!(buf[0], b.sid as u8);
        // 关 a 后 b 仍可用（同一 WS 未断）。
        a.shutdown().await.unwrap();
        drop(a);
        b.write_all(b"again").await.unwrap();
        let mut buf = [0u8; 6];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf[1..], b"again");
        drop(b);
        server.abort();
    }

    #[test]
    fn config_errors() {
        // 未知 plugin 明确报错；已知 plugin 解析通过。
        let mut cfg = ss_cfg("aes-256-gcm", "pw");
        cfg.plugin = "unknown-plugin".into();
        let err = parse_plugin(&cfg, "example.com")
            .err()
            .expect("未知 plugin 应报错");
        assert!(err.contains("plugin"), "{err}");
        cfg.plugin = "obfs-local".into();
        cfg.plugin_opts = "obfs=http".into();
        assert!(matches!(
            parse_plugin(&cfg, "example.com").unwrap(),
            Some(SsPlugin::ObfsHttp { .. })
        ));
        // 未知方法。
        let err = prepare(&ss_cfg("aes-256-gcmx", "pw"))
            .err()
            .expect("未知方法应报错");
        assert!(err.contains("不支持"), "{err}");
        // SS2022 PSK 非 base64 / 长度不符。
        assert!(prepare(&ss_cfg("2022-blake3-aes-128-gcm", "pw")).is_err());
        assert!(prepare(&ss_cfg(
            "2022-blake3-aes-128-gcm",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        ))
        .is_err());
        // ChaCha + iPSK 链报错；AES + iPSK 链可接受。
        let psk16 = "AAECAwQFBgcICQoLDA0ODw==";
        assert!(prepare(&ss_cfg(
            "2022-blake3-chacha20-poly1305",
            &format!("{psk16}:{psk16}")
        ))
        .is_err());
        assert!(prepare(&ss_cfg(
            "2022-blake3-aes-128-gcm",
            &format!("{psk16}:{psk16}")
        ))
        .is_ok());
        // 空 password / method。
        assert!(prepare(&ss_cfg("aes-256-gcm", "")).is_err());
        assert!(prepare(&ss_cfg("", "pw")).is_err());
    }

    #[test]
    fn ss2022_header_codec() {
        // 首包头编解码：固定头/变量头可被独立解析，identity
        // headers 长度 = (chain-1)*16。
        let method = parse_method("2022-blake3-aes-128-gcm").unwrap();
        let ipsk: Vec<u8> = (0..16).collect();
        let upsk: Vec<u8> = (16..32).collect();
        let chain = vec![ipsk, upsk.clone()];
        let salt: Vec<u8> = (32..48).collect();
        let addr = encode_address("example.com", 443).unwrap();
        let ts = 1_700_000_000u64;
        let wire =
            build_ss2022_initial(method, &chain, &addr, &salt, 5, ts);
        assert_eq!(&wire[..16], &salt[..]);
        assert_eq!(
            &wire[16..32],
            &tcp_identity_headers(&chain, &salt)[..]
        );
        let key = ss2022_session_subkey(&upsk, &salt, 16);
        let fixed = aead_open(
            method.cipher,
            &key,
            &nonce_bytes(0),
            &wire[32..32 + 11 + TAG_LEN],
            "固定头",
        )
        .unwrap();
        assert_eq!(fixed[0], 0);
        assert_eq!(
            u64::from_be_bytes(fixed[1..9].try_into().unwrap()),
            ts
        );
        let var_len =
            u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
        assert_eq!(var_len, addr.len() + 2 + 5);
        let variable = aead_open(
            method.cipher,
            &key,
            &nonce_bytes(1),
            &wire[32 + 11 + TAG_LEN..],
            "变量头",
        )
        .unwrap();
        assert_eq!(&variable[..addr.len()], &addr[..]);
        assert_eq!(
            u16::from_be_bytes([
                variable[addr.len()],
                variable[addr.len() + 1]
            ]),
            5
        );
        // 时间戳校验。
        assert!(validate_timestamp(&ts.to_be_bytes(), ts + 30).is_ok());
        assert!(validate_timestamp(&ts.to_be_bytes(), ts + 31).is_err());
    }

    #[test]
    fn replay_window() {
        let mut window = ReplayWindow::new();
        assert!(window.check_and_record(10));
        assert!(!window.check_and_record(10));
        assert!(window.check_and_record(9));
        assert!(!window.check_and_record(9));
        assert!(window.check_and_record(2000));
        // 滑出窗口的旧 ID 拒绝。
        assert!(!window.check_and_record(10));
        assert!(window.check_and_record(1500));
    }

    // MARK: AEAD TCP 回环假服务器


    async fn read_aead_chunk(
        stream: &mut tokio::net::TcpStream,
        method: Method,
        recv_key: &[u8],
        nonce: &mut u64,
    ) -> std::io::Result<Vec<u8>> {
        let mut len_sealed = [0u8; 2 + TAG_LEN];
        stream.read_exact(&mut len_sealed).await?;
        let len_bytes = aead_open(
            method.cipher,
            recv_key,
            &nonce_bytes(*nonce),
            &len_sealed,
            "len",
        )
        .map_err(std::io::Error::other)?;
        *nonce += 1;
        let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
        let mut sealed = vec![0u8; len + TAG_LEN];
        stream.read_exact(&mut sealed).await?;
        let plain = aead_open(
            method.cipher,
            recv_key,
            &nonce_bytes(*nonce),
            &sealed,
            "payload",
        )
        .map_err(std::io::Error::other)?;
        *nonce += 1;
        Ok(plain)
    }

    /// 假 ss 服务端（SIP004）：校验首 chunk 地址头，累积
    /// payload 到 expected 字节（或客户端半关闭 EOF）后以
    /// 自身 salt + 分块 echo 回去。
    async fn aead_echo_server(
        listener: tokio::net::TcpListener,
        method_name: &'static str,
        password: &'static str,
        expected: usize,
    ) {
        let method = parse_method(method_name).unwrap();
        let master = evp_bytes_to_key(password.as_bytes(), method.key_len);
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut salt = vec![0u8; method.key_len];
        stream.read_exact(&mut salt).await.unwrap();
        let recv_key =
            hkdf_sha1_subkey(&master, &salt, method.key_len);
        let mut nonce = 0u64;
        let addr = read_aead_chunk(&mut stream, method, &recv_key, &mut nonce).await.unwrap();
        assert_eq!(addr, encode_address("127.0.0.1", 443).unwrap());
        let mut accumulated = Vec::new();
        while accumulated.len() < expected {
            match read_aead_chunk(&mut stream, method, &recv_key, &mut nonce).await {
                Ok(chunk) => accumulated.extend_from_slice(&chunk),
                Err(_) => break, // 客户端半关闭
            }
        }
        let send_salt = crate::random_bytes(method.key_len);
        let send_key =
            hkdf_sha1_subkey(&master, &send_salt, method.key_len);
        let mut wire = send_salt;
        let mut send_nonce = 0u64;
        for chunk in accumulated.chunks(AEAD_MAX_CHUNK) {
            wire.extend(
                aead_seal(
                    method.cipher,
                    &send_key,
                    &nonce_bytes(send_nonce),
                    &(chunk.len() as u16).to_be_bytes(),
                )
                .unwrap(),
            );
            send_nonce += 1;
            wire.extend(
                aead_seal(
                    method.cipher,
                    &send_key,
                    &nonce_bytes(send_nonce),
                    chunk,
                )
                .unwrap(),
            );
            send_nonce += 1;
        }
        stream.write_all(&wire).await.unwrap();
    }

    #[tokio::test]
    async fn aead_tcp_echo_all_methods() {
        for method_name in [
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
        ] {
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(aead_echo_server(
                listener,
                method_name,
                "password",
                usize::MAX,
            ));
            let mut stream = connect_stream(
                &node_cfg(port),
                &ss_cfg(method_name, "password"),
                "127.0.0.1",
                443,
            )
            .await
            .unwrap();
            stream.write_all(b"ping").await.unwrap();
            // 半关闭后仍可读响应。
            stream.shutdown().await.unwrap();
            let mut buf = [0u8; 4];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                stream.read_exact(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buf, b"ping", "{method_name}");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn aead_tcp_large_payload() {
        // 跨多个 0x3FFF 分块的双向大载荷。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let payload: Vec<u8> =
            (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let server = tokio::spawn(aead_echo_server(
            listener,
            "aes-256-gcm",
            "password",
            payload.len(),
        ));
        let mut stream = connect_stream(
            &node_cfg(port),
            &ss_cfg("aes-256-gcm", "password"),
            "127.0.0.1",
            443,
        )
        .await
        .unwrap();
        stream.write_all(&payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_exact(&mut echoed),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(echoed, payload);
        server.await.unwrap();
    }

    // MARK: SS2022 TCP 回环假服务器

    /// 假 ss2022 服务端：校验固定/变量头（type、时间戳、
    /// 地址、padding），读一个 chunk 后按响应格式 echo。
    /// identity_len 为 SIP023 identity headers 字节数。
    async fn ss2022_echo_server(
        listener: tokio::net::TcpListener,
        method_name: &'static str,
        password: &'static str,
    ) {
        let method = parse_method(method_name).unwrap();
        let chain = parse_psk_chain(password, method.key_len).unwrap();
        let upsk = chain.last().unwrap().clone();
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut salt = vec![0u8; method.key_len];
        stream.read_exact(&mut salt).await.unwrap();
        if chain.len() > 1 {
            let mut identity = vec![0u8; (chain.len() - 1) * 16];
            stream.read_exact(&mut identity).await.unwrap();
            assert_eq!(identity, tcp_identity_headers(&chain, &salt));
        }
        let recv_key =
            ss2022_session_subkey(&upsk, &salt, method.key_len);
        let mut fixed_sealed = vec![0u8; 11 + TAG_LEN];
        stream.read_exact(&mut fixed_sealed).await.unwrap();
        let fixed = aead_open(
            method.cipher,
            &recv_key,
            &nonce_bytes(0),
            &fixed_sealed,
            "固定头",
        )
        .unwrap();
        assert_eq!(fixed[0], 0);
        validate_timestamp(&fixed[1..9], now_secs()).unwrap();
        let var_len =
            u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
        let mut var_sealed = vec![0u8; var_len + TAG_LEN];
        stream.read_exact(&mut var_sealed).await.unwrap();
        let variable = aead_open(
            method.cipher,
            &recv_key,
            &nonce_bytes(1),
            &var_sealed,
            "变量头",
        )
        .unwrap();
        let (host, port, used) = decode_address(&variable).unwrap();
        assert_eq!((host.as_str(), port), ("example.com", 443));
        let padding_len =
            u16::from_be_bytes([variable[used], variable[used + 1]])
                as usize;
        assert!((1..=900).contains(&padding_len));
        assert_eq!(variable.len(), used + 2 + padding_len);
        // 后续 chunk（nonce 从 2 起）。
        let mut nonce = 2u64;
        let mut len_sealed = [0u8; 2 + TAG_LEN];
        stream.read_exact(&mut len_sealed).await.unwrap();
        let len_bytes = aead_open(
            method.cipher,
            &recv_key,
            &nonce_bytes(nonce),
            &len_sealed,
            "len",
        )
        .unwrap();
        nonce += 1;
        let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]])
            as usize;
        let mut sealed = vec![0u8; len + TAG_LEN];
        stream.read_exact(&mut sealed).await.unwrap();
        let payload = aead_open(
            method.cipher,
            &recv_key,
            &nonce_bytes(nonce),
            &sealed,
            "payload",
        )
        .unwrap();
        assert_eq!(payload, b"ping");
        // 响应：salt + AEAD(固定头 type=1/ts/请求 salt 回显/
        // 载荷长度) + AEAD(载荷)。
        let send_salt = crate::random_bytes(method.key_len);
        let send_key =
            ss2022_session_subkey(&upsk, &send_salt, method.key_len);
        let mut fixed = vec![1u8];
        fixed.extend_from_slice(&now_secs().to_be_bytes());
        fixed.extend_from_slice(&salt);
        fixed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        let mut wire = send_salt;
        wire.extend(
            aead_seal(method.cipher, &send_key, &nonce_bytes(0), &fixed)
                .unwrap(),
        );
        wire.extend(
            aead_seal(
                method.cipher,
                &send_key,
                &nonce_bytes(1),
                &payload,
            )
            .unwrap(),
        );
        stream.write_all(&wire).await.unwrap();
    }

    #[tokio::test]
    async fn ss2022_tcp_echo() {
        // (method, password)：aes-128 / aes-256 / chacha /
        // aes-128 + SIP023 iPSK 链。
        let psk16 = "AAECAwQFBgcICQoLDA0ODw==";
        let psk32 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let cases: [(&str, String); 4] = [
            ("2022-blake3-aes-128-gcm", psk16.into()),
            ("2022-blake3-aes-256-gcm", psk32.into()),
            ("2022-blake3-chacha20-poly1305", psk32.into()),
            (
                "2022-blake3-aes-128-gcm",
                format!("{psk16}:{psk16}"),
            ),
        ];
        for (method_name, password) in cases {
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .unwrap();
            let port = listener.local_addr().unwrap().port();
            // password 需 'static 给假服务器：泄漏测试字符串可接受。
            let password_static: &'static str =
                Box::leak(password.clone().into_boxed_str());
            let method_static: &'static str =
                Box::leak(method_name.to_string().into_boxed_str());
            let server = tokio::spawn(ss2022_echo_server(
                listener,
                method_static,
                password_static,
            ));
            let mut stream = connect_stream(
                &node_cfg(port),
                &ss_cfg(method_name, &password),
                "example.com",
                443,
            )
            .await
            .unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                stream.read_exact(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buf, b"ping", "{method_name}");
            server.await.unwrap();
        }
    }

    // MARK: 旧流加密 TCP 回环

    #[tokio::test]
    async fn legacy_tcp_echo() {
        for method_name in
            ["aes-128-cfb", "aes-256-ctr", "chacha20", "salsa20", "rc4-md5"]
        {
            let spec = parse_legacy(method_name).unwrap();
            let key = evp_bytes_to_key(b"password", spec.key_len);
            let listener =
                tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .unwrap();
            let port = listener.local_addr().unwrap().port();
            let server_key = key.clone();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut iv = vec![0u8; spec.iv_len];
                stream.read_exact(&mut iv).await.unwrap();
                let mut cipher =
                    LegacyCipher::new(spec, server_key.clone(), iv);
                // 地址头(7) + "ping"(4)，流式累积解密。
                let mut plain = Vec::new();
                let mut tmp = [0u8; 64];
                while plain.len() < 11 {
                    let n = stream.read(&mut tmp).await.unwrap();
                    assert!(n > 0);
                    plain.extend(cipher.process(&tmp[..n], false));
                }
                assert_eq!(
                    &plain[..7],
                    &encode_address("127.0.0.1", 443).unwrap()[..]
                );
                assert_eq!(&plain[7..11], b"ping");
                let send_iv = crate::random_bytes(spec.iv_len);
                let mut send_cipher = LegacyCipher::new(
                    spec,
                    server_key,
                    send_iv.clone(),
                );
                let mut wire = send_iv;
                wire.extend(send_cipher.process(b"pong", true));
                stream.write_all(&wire).await.unwrap();
            });
            let mut stream = connect_stream(
                &node_cfg(port),
                &ss_cfg(method_name, "password"),
                "127.0.0.1",
                443,
            )
            .await
            .unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                stream.read_exact(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buf, b"pong", "{method_name}");
            server.await.unwrap();
        }
    }

    // MARK: UDP 回环

    #[tokio::test]
    async fn aead_udp_echo() {
        for method_name in ["aes-256-gcm", "chacha20-ietf-poly1305"] {
            let method = parse_method(method_name).unwrap();
            let master =
                evp_bytes_to_key(b"password", method.key_len);
            let socket =
                tokio::net::UdpSocket::bind("127.0.0.1:0")
                    .await
                    .unwrap();
            let port = socket.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let (salt, sealed) = buf[..n].split_at(method.key_len);
                let subkey =
                    hkdf_sha1_subkey(&master, salt, method.key_len);
                let plain = aead_open(
                    method.cipher,
                    &subkey,
                    &nonce_bytes(0),
                    sealed,
                    "udp",
                )
                .unwrap();
                let (host, port, used) =
                    decode_address(&plain).unwrap();
                assert_eq!((host.as_str(), port), ("example.com", 53));
                assert_eq!(&plain[used..], b"query");
                // 原样 echo（地址头 + payload）。
                let send_salt = crate::random_bytes(method.key_len);
                let send_key = hkdf_sha1_subkey(
                    &master,
                    &send_salt,
                    method.key_len,
                );
                let mut packet = send_salt;
                packet.extend(
                    aead_seal(
                        method.cipher,
                        &send_key,
                        &nonce_bytes(0),
                        &plain,
                    )
                    .unwrap(),
                );
                socket.connect(peer).await.unwrap();
                socket.send(&packet).await.unwrap();
            });
            let udp = open_udp(
                &node_cfg(port),
                &ss_cfg(method_name, "password"),
            )
            .await
            .unwrap();
            udp.send_to("example.com", 53, b"query").await.unwrap();
            let (host, port, payload) = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                udp.recv(),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                (host.as_str(), port, payload.as_slice()),
                ("example.com", 53, b"query".as_slice()),
                "{method_name}"
            );
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn ss2022_udp_echo() {
        let psk16 = "AAECAwQFBgcICQoLDA0ODw==";
        let psk32 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let cases: [(&str, String); 3] = [
            ("2022-blake3-aes-128-gcm", psk16.into()),
            // SIP023 iPSK 链（UDP identity headers）。
            (
                "2022-blake3-aes-128-gcm",
                format!("{psk16}:{psk16}"),
            ),
            ("2022-blake3-chacha20-poly1305", psk32.into()),
        ];
        for (method_name, password) in cases {
            let method = parse_method(method_name).unwrap();
            let chain =
                parse_psk_chain(&password, method.key_len).unwrap();
            let upsk = chain.last().unwrap().clone();
            let socket =
                tokio::net::UdpSocket::bind("127.0.0.1:0")
                    .await
                    .unwrap();
            let port = socket.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let datagram = &buf[..n];
                // 解码客户端数据报，取出 client session ID 与
                // 主头，校验后构造响应。
                let (client_session, main_header) =
                    if method.cipher == CipherKind::ChaCha {
                        let mut nonce = [0u8; 24];
                        nonce.copy_from_slice(&datagram[..24]);
                        let body = xchacha_open(
                            &upsk,
                            &nonce,
                            &datagram[24..],
                        )
                        .unwrap();
                        let mut session = [0u8; 8];
                        session.copy_from_slice(&body[..8]);
                        assert_eq!(
                            u64::from_be_bytes(
                                body[8..16].try_into().unwrap()
                            ),
                            0
                        );
                        (session, body[16..].to_vec())
                    } else {
                        let mut separate_encrypted = [0u8; 16];
                        separate_encrypted
                            .copy_from_slice(&datagram[..16]);
                        // separate header 以首个 iPSK 加密。
                        let separate_plain = aes_block_decrypt(
                            &chain[0],
                            &separate_encrypted,
                        );
                        let mut session = [0u8; 8];
                        session.copy_from_slice(&separate_plain[..8]);
                        assert_eq!(
                            u64::from_be_bytes(
                                separate_plain[8..16]
                                    .try_into()
                                    .unwrap()
                            ),
                            0
                        );
                        let identity_len = (chain.len() - 1) * 16;
                        assert_eq!(
                            &datagram[16..16 + identity_len],
                            &udp_identity_headers(
                                &chain,
                                &separate_plain
                            )[..]
                        );
                        let subkey = ss2022_session_subkey(
                            &upsk,
                            &session,
                            method.key_len,
                        );
                        let mut nonce = [0u8; 12];
                        nonce.copy_from_slice(&separate_plain[4..16]);
                        let main = aead_open(
                            method.cipher,
                            &subkey,
                            &nonce,
                            &datagram[16 + identity_len..],
                            "udp",
                        )
                        .unwrap();
                        (session, main)
                    };
                // 主头：type=0 + ts + padding 长度 0 + 地址 + 载荷。
                assert_eq!(main_header[0], 0);
                validate_timestamp(&main_header[1..9], now_secs())
                    .unwrap();
                assert_eq!(&main_header[9..11], &[0, 0]);
                let (host, port, used) =
                    decode_address(&main_header[11..]).unwrap();
                assert_eq!((host.as_str(), port), ("example.com", 53));
                assert_eq!(&main_header[11 + used..], b"query");
                // 响应主头：type=1 + ts + client session 回显 +
                // padding 长度 0 + 地址 + 载荷。
                let server_session = [9u8; 8];
                let mut response_main = vec![1u8];
                response_main
                    .extend_from_slice(&now_secs().to_be_bytes());
                response_main.extend_from_slice(&client_session);
                response_main.extend_from_slice(&[0, 0]);
                response_main.extend_from_slice(
                    &encode_address("example.com", 53).unwrap(),
                );
                response_main.extend_from_slice(b"answer");
                let packet = if method.cipher == CipherKind::ChaCha {
                    let mut body = server_session.to_vec();
                    body.extend_from_slice(&0u64.to_be_bytes());
                    body.extend_from_slice(&response_main);
                    let mut nonce = [0u8; 24];
                    nonce.copy_from_slice(&crate::random_bytes(24));
                    let mut packet = nonce.to_vec();
                    packet.extend(
                        xchacha_seal(&upsk, &nonce, &body).unwrap(),
                    );
                    packet
                } else {
                    let mut separate_plain = [0u8; 16];
                    separate_plain[..8]
                        .copy_from_slice(&server_session);
                    // packet ID = 0，后 8 字节已为零。
                    let subkey = ss2022_session_subkey(
                        &upsk,
                        &server_session,
                        method.key_len,
                    );
                    let mut nonce = [0u8; 12];
                    nonce.copy_from_slice(&separate_plain[4..16]);
                    let mut packet =
                        aes_block_encrypt(&upsk, &separate_plain)
                            .to_vec();
                    packet.extend(
                        aead_seal(
                            method.cipher,
                            &subkey,
                            &nonce,
                            &response_main,
                        )
                        .unwrap(),
                    );
                    packet
                };
                socket.connect(peer).await.unwrap();
                socket.send(&packet).await.unwrap();
            });
            let udp = open_udp(
                &node_cfg(port),
                &ss_cfg(method_name, &password),
            )
            .await
            .unwrap();
            udp.send_to("example.com", 53, b"query").await.unwrap();
            let (host, port, payload) = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                udp.recv(),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                (host.as_str(), port, payload.as_slice()),
                ("example.com", 53, b"answer".as_slice()),
                "{method_name}"
            );
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn legacy_udp_echo() {
        let spec = parse_legacy("aes-128-cfb").unwrap();
        let key = evp_bytes_to_key(b"password", spec.key_len);
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap();
        let port = socket.local_addr().unwrap().port();
        let server_key = key.clone();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let (iv, encrypted) = buf[..n].split_at(spec.iv_len);
            let mut cipher = LegacyCipher::new(
                spec,
                server_key.clone(),
                iv.to_vec(),
            );
            let plain = cipher.process(encrypted, false);
            let (host, port, used) = decode_address(&plain).unwrap();
            assert_eq!((host.as_str(), port), ("example.com", 53));
            assert_eq!(&plain[used..], b"query");
            let send_iv = crate::random_bytes(spec.iv_len);
            let mut send_cipher =
                LegacyCipher::new(spec, server_key, send_iv.clone());
            let mut packet = send_iv;
            packet.extend(send_cipher.process(&plain, true));
            socket.connect(peer).await.unwrap();
                socket.send(&packet).await.unwrap();
        });
        let udp = open_udp(
            &node_cfg(port),
            &ss_cfg("aes-128-cfb", "password"),
        )
        .await
        .unwrap();
        udp.send_to("example.com", 53, b"query").await.unwrap();
        let (host, port, payload) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            udp.recv(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            (host.as_str(), port, payload.as_slice()),
            ("example.com", 53, b"query".as_slice())
        );
        server.await.unwrap();
    }
    #[test]
    fn xchacha20_ietf_poly1305_roundtrip() {
        // 方法解析 + prepare 放行。
        let method = parse_method("xchacha20-ietf-poly1305").unwrap();
        assert_eq!(method.key_len, 32);
        assert_eq!(method.cipher, CipherKind::XChaCha);
        let prepared =
            prepare(&ss_cfg("xchacha20-ietf-poly1305", "pw")).unwrap();
        // TCP 首包 + 分块往返（salt 32B、24B nonce 计数器）。
        let addr = encode_address("example.com", 443).unwrap();
        let (wire, mut encoder, _decoder) =
            build_initial(&prepared, &addr, None).unwrap();
        assert!(wire.len() > 32);
        let chunk = encoder.encode(b"hello-xchacha").unwrap();
        // 服务端侧解码器：以主密钥构造 Decoder 喂全部 wire。
        let master = match &prepared {
            Prepared::Aead { master_key, .. } => master_key.clone(),
            _ => panic!("应为 AEAD"),
        };
        let mut decoder = Decoder::Aead {
            method,
            base_key: master,
            request_salt: Vec::new(),
            stage: Stage::Salt,
            key: None,
            nonce: 0,
        };
        let mut buf = BytesMut::from(&wire[..]);
        buf.extend_from_slice(&chunk);
        let mut plain = Vec::new();
        while decoder.step(&mut buf, &mut plain).unwrap() {}
        assert!(plain.starts_with(&addr), "{plain:?}");
        assert!(plain.ends_with(b"hello-xchacha"), "{plain:?}");
        // UDP 单包往返。
        let inner = UdpInner::from_prepared(&prepared);
        let packet = inner.encode(&addr, b"udp-xchacha", None).unwrap();
        let (host, port, data) = inner.decode(&packet, None).unwrap();
        assert_eq!((host.as_str(), port), ("example.com", 443));
        assert_eq!(data, b"udp-xchacha");
    }
}
