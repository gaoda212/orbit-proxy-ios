//! SSH 客户端（Surge 手册 ssh 策略，自 Swift SSHClient 迁移，
//! 与真实 OpenSSH 服务端互通验证见 docs/interop-testing.md）：
//! - KEX：mlkem768x25519-sha256（手册优先）/ curve25519-sha256
//! - 加密：aes128-gcm@openssh.com（长度明文作 AAD）
//! - 认证：密码 / keyboard-interactive（密码应答）/ OpenSSH
//!   未加密私钥（ed25519、ecdsa-256/384、rsa）
//! - 主机签名校验 ed25519/ecdsa-256/384/rsa，
//!   server-fingerprint 与 host-key blob 校验
//! - direct-tcpip 通道、窗口流控、idle keepalive
//! 无 UDP（手册一致）。

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use bytes::Bytes;
use ml_kem::{EncodedSizeUser, KemCore};
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::chain::{BoxStream, ChunkReadHalf, ChunkWriteHalf, StreamAdapter};
use crate::config::NodeConfig;
use crate::tls_client::IO_TIMEOUT;

// MARK: 编解码工具

fn ssh_string(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

fn ssh_mpint(data: &[u8]) -> Vec<u8> {
    let mut bytes = data.to_vec();
    while bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        bytes.remove(0);
    }
    if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        bytes.insert(0, 0);
    }
    ssh_string(&bytes)
}

struct Cursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }
    fn byte(&mut self) -> Option<u8> {
        let b = *self.data.get(self.offset)?;
        self.offset += 1;
        Some(b)
    }
    fn uint32(&mut self) -> Option<u32> {
        let bytes = self.data.get(self.offset..self.offset + 4)?;
        self.offset += 4;
        Some(u32::from_be_bytes(bytes.try_into().unwrap()))
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.uint32()? as usize;
        let bytes = self.data.get(self.offset..self.offset + len)?;
        self.offset += len;
        Some(bytes)
    }
    fn boolean(&mut self) -> bool {
        self.byte().is_some_and(|b| b != 0)
    }
}

// MARK: 包层

/// 密钥调度构造时展开并缓存：此前每包 new_from_slice
/// 重做 AES 密钥扩展 + GHASH 预计算，且 seal/open
/// 各分配整包 Vec 再拷贝。
struct SendCipher {
    cipher: aes_gcm::Aes128Gcm,
    iv: [u8; 12],
}

struct RecvCipher {
    cipher: aes_gcm::Aes128Gcm,
    iv: [u8; 12],
}

fn nonce(iv: &[u8; 12], seq: u32) -> [u8; 12] {
    let mut nonce = *iv;
    let counter =
        u32::from_be_bytes([iv[8], iv[9], iv[10], iv[11]]).wrapping_add(seq);
    nonce[8..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

struct SshWriter {
    write: tokio::io::WriteHalf<BoxStream>,
    seq: u32,
    cipher: Option<SendCipher>,
}

impl SshWriter {
    async fn send_packet(&mut self, payload: &[u8]) -> Result<(), String> {
        // AEAD（aes128-gcm）时长度字段明文作 AAD，对齐的是
        // 加密部分（1+payload+padding）到块长 16；明文阶段
        // 对齐含长度字段的总长到 8。旧实现一律含长度对齐
        // 16，OpenSSH 报 padding error / MAC incorrect
        // （真实 sshd 实测）。
        let (block, base) = if self.cipher.is_some() {
            (16usize, 1 + payload.len())
        } else {
            (8usize, 4 + 1 + payload.len())
        };
        let mut padding = block - (base % block);
        if padding < 4 {
            padding += block;
        }
        let length = 1 + payload.len() + padding;
        let mut packet = Vec::with_capacity(4 + length + 16);
        packet.extend_from_slice(&(length as u32).to_be_bytes());
        packet.push(padding as u8);
        packet.extend_from_slice(payload);
        packet.extend_from_slice(&crate::random_bytes(padding));
        let out = if let Some(cipher) = &self.cipher {
            let (aad, body) = packet.split_at_mut(4);
            let tag = cipher
                .cipher
                .encrypt_in_place_detached(
                    aes_gcm::Nonce::from_slice(
                        &nonce(&cipher.iv, self.seq),
                    ),
                    aad,
                    body,
                )
                .map_err(|_| "SSH 加密失败".to_string())?;
            packet.extend_from_slice(&tag);
            packet
        } else {
            packet
        };
        self.write
            .write_all(&out)
            .await
            .map_err(|e| format!("SSH 发送失败：{e}"))?;
        self.write
            .flush()
            .await
            .map_err(|e| format!("SSH 发送失败：{e}"))?;
        self.seq = self.seq.wrapping_add(1);
        Ok(())
    }
}

struct SshReader {
    read: tokio::io::ReadHalf<BoxStream>,
    seq: u32,
    cipher: Option<RecvCipher>,
    buffer: Vec<u8>,
}

impl SshReader {
    async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(n);
        if !self.buffer.is_empty() {
            let take = n.min(self.buffer.len());
            out.extend_from_slice(&self.buffer[..take]);
            self.buffer.drain(..take);
        }
        while out.len() < n {
            let mut chunk = vec![0u8; n - out.len()];
            let read = tokio::time::timeout(
                Duration::from_secs(120),
                self.read.read(&mut chunk),
            )
            .await
            .map_err(|_| "SSH 读取超时".to_string())?
            .map_err(|e| format!("SSH 读取失败：{e}"))?;
            if read == 0 {
                return Err("SSH 连接被服务端关闭".into());
            }
            out.extend_from_slice(&chunk[..read]);
        }
        Ok(out)
    }
    async fn read_line(&mut self) -> Result<String, String> {
        let mut line = Vec::new();
        loop {
            let byte = self.read_exact(1).await?[0];
            line.push(byte);
            if line.ends_with(b"\r\n") || line.len() > 4096 {
                return Ok(String::from_utf8_lossy(&line)
                    .trim()
                    .to_string());
            }
        }
    }
    async fn receive_packet(&mut self) -> Result<Vec<u8>, String> {
        let length_data = self.read_exact(4).await?;
        let length = u32::from_be_bytes(
            length_data.as_slice().try_into().unwrap(),
        ) as usize;
        if length == 0 || length > 35000 {
            return Err(format!("SSH 包长度异常 {length}"));
        }
        let mut body = self.read_exact(length).await?;
        if self.cipher.is_some() {
            let tag = self.read_exact(16).await?;
            let cipher = self.cipher.as_ref().expect("cipher");
            cipher
                .cipher
                .decrypt_in_place_detached(
                    aes_gcm::Nonce::from_slice(
                        &nonce(&cipher.iv, self.seq),
                    ),
                    &length_data,
                    &mut body,
                    aes_gcm::aead::Tag::<aes_gcm::Aes128Gcm>::from_slice(
                        &tag,
                    ),
                )
                .map_err(|_| "SSH 解密校验失败".to_string())?;
        }
        self.seq = self.seq.wrapping_add(1);
        let padding = *body.first().ok_or("SSH 包为空")? as usize;
        if body.len() <= 1 + padding {
            return Err("SSH 包填充异常".into());
        }
        Ok(body[1..body.len() - padding].to_vec())
    }
}

struct SshConn {
    reader: SshReader,
    writer: Arc<tokio::sync::Mutex<SshWriter>>,
}

impl SshConn {
    async fn send(&mut self, payload: &[u8]) -> Result<(), String> {
        self.writer.lock().await.send_packet(payload).await
    }
    /// 跳过 ignore/debug/unimplemented/global-request/banner
    /// 取下一有效包（banner 在认证阶段由服务端发送，旧 Swift
    /// 实现未跳过，配 Banner 的 sshd 会认证失败）。
    async fn next_packet(&mut self) -> Result<Vec<u8>, String> {
        loop {
            let packet = self.reader.receive_packet().await?;
            match packet.first() {
                Some(2 | 3 | 4 | 53) => continue,
                Some(80) => {
                    let mut cursor = Cursor::new(&packet);
                    cursor.byte();
                    cursor.string();
                    if cursor.boolean() {
                        self.send(&[82]).await?;
                    }
                    continue;
                }
                _ => return Ok(packet),
            }
        }
    }
}

// MARK: 握手

pub async fn connect_stream(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<BoxStream, String> {
    let base = crate::chain::dial_tcp(cfg, &cfg.host, cfg.port).await?;
    let (read, write) = tokio::io::split(base);
    let mut conn = SshConn {
        reader: SshReader {
            read,
            seq: 0,
            cipher: None,
            buffer: Vec::new(),
        },
        writer: Arc::new(tokio::sync::Mutex::new(SshWriter {
            write,
            seq: 0,
            cipher: None,
        })),
    };
    let handshake = async {
        let session_id = kex(&mut conn, cfg).await?;
        // 服务请求 ssh-userauth。
        let mut service = vec![5u8];
        service.extend_from_slice(&ssh_string(b"ssh-userauth"));
        conn.send(&service).await?;
        let accept = conn.next_packet().await?;
        if accept.first() != Some(&6) {
            return Err("SSH 服务请求被拒".into());
        }
        authenticate(&mut conn, cfg, &session_id).await?;
        open_channel(&mut conn, target_host, target_port).await
    };
    let channel = tokio::time::timeout(IO_TIMEOUT, handshake)
        .await
        .map_err(|_| "SSH 握手超时".to_string())??;
    // idle keepalive。
    let idle = if cfg.ssh_idle_timeout == 0 {
        180
    } else {
        cfg.ssh_idle_timeout
    };
    if idle > 0 {
        let writer = conn.writer.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(idle)).await;
                let mut request = vec![80u8];
                request.extend_from_slice(&ssh_string(b"keepalive@openssh.com"));
                request.push(1);
                if writer.lock().await.send_packet(&request).await.is_err() {
                    return;
                }
            }
        });
    }
    let shared = Arc::new(SshShared {
        remote_window: Mutex::new(channel.remote_window),
        notify: tokio::sync::Notify::new(),
    });
    let read_half = SshReadHalf {
        conn,
        remote_channel: channel.remote_channel,
        shared: shared.clone(),
        finished: false,
    };
    let write_half = SshWriteHalf {
        writer: read_half.conn.writer.clone(),
        remote_channel: channel.remote_channel,
        remote_max_packet: channel.remote_max_packet,
        shared,
        closed: false,
    };
    Ok(Box::pin(StreamAdapter::new(read_half, write_half)))
}

struct ChannelInfo {
    remote_channel: u32,
    remote_window: u32,
    remote_max_packet: u32,
}

/// mlkem768x25519-sha256 混合共享秘密：SHA256(ML-KEM SS || X25519 SS)。
fn mlkem768x25519_shared_secret(mlkem_ss: &[u8], x25519_ss: &[u8]) -> [u8; 32] {
    let mut hasher = sha2::Sha256::new();
    hasher.update(mlkem_ss);
    hasher.update(x25519_ss);
    hasher.finalize().into()
}

async fn kex(conn: &mut SshConn, cfg: &NodeConfig) -> Result<Vec<u8>, String> {
    let client_version = "SSH-2.0-Orbit";
    {
        let mut writer = conn.writer.lock().await;
        writer
            .write
            .write_all(format!("{client_version}\r\n").as_bytes())
            .await
            .map_err(|e| format!("SSH 发送失败：{e}"))?;
        writer
            .write
            .flush()
            .await
            .map_err(|e| format!("SSH 发送失败：{e}"))?;
    }
    let server_version = loop {
        let line = conn.reader.read_line().await?;
        if line.starts_with("SSH-") {
            break line;
        }
    };
    let kex_algorithms =
        "mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org";
    let host_key_algorithms = "ssh-ed25519,ecdsa-sha2-nistp256,\
        ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256,ssh-rsa";
    let mut kexinit = vec![20u8];
    kexinit.extend_from_slice(&crate::random_bytes(16));
    for list in [
        kex_algorithms,
        host_key_algorithms,
        "aes128-gcm@openssh.com",
        "aes128-gcm@openssh.com",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        kexinit.extend_from_slice(&ssh_string(list.as_bytes()));
    }
    kexinit.push(0);
    kexinit.extend_from_slice(&[0, 0, 0, 0]);
    conn.send(&kexinit).await?;
    let server_kexinit = conn.next_packet().await?;
    if server_kexinit.first() != Some(&20) {
        return Err("SSH 未收到 KEXINIT".into());
    }
    // 协商结果：客户端列表中第一个服务端也支持的 KEX。
    let server_kex_list = parse_kexinit_lists(&server_kexinit)
        .and_then(|lists| lists.into_iter().next())
        .unwrap_or_default();
    let chosen = kex_algorithms
        .split(',')
        .find(|alg| server_kex_list.split(',').any(|s| s == *alg))
        .ok_or_else(|| {
            format!(
                "SSH 无共同 KEX 算法（服务端：{server_kex_list}）"
            )
        })?;
    // 临时密钥。
    let x_secret = x25519_dalek::StaticSecret::from(
        <[u8; 32]>::try_from(crate::random_bytes(32).as_slice()).unwrap(),
    );
    let x_public = x25519_dalek::PublicKey::from(&x_secret);
    let mut rng = rand_core::OsRng;
    let (mlkem_dk, client_public) = if chosen.starts_with("mlkem") {
        let (dk, ek) = ml_kem::MlKem768::generate(&mut rng);
        let mut public = ek.as_bytes().to_vec();
        public.extend_from_slice(x_public.as_bytes());
        (Some(dk), public)
    } else {
        (None, x_public.as_bytes().to_vec())
    };
    let mut init = vec![30u8];
    init.extend_from_slice(&ssh_string(&client_public));
    conn.send(&init).await?;
    let reply = conn.next_packet().await?;
    if reply.first() != Some(&31) {
        return Err(format!(
            "SSH KEX 失败（chosen={chosen}，服务端回复类型 {:?}）",
            reply.first()
        ));
    }
    let mut cursor = Cursor::new(&reply);
    cursor.byte();
    let host_key_blob = cursor
        .string()
        .ok_or("SSH KEX 回复解析失败")?
        .to_vec();
    let server_public = cursor
        .string()
        .ok_or("SSH KEX 回复解析失败")?
        .to_vec();
    let signature_blob = cursor
        .string()
        .ok_or("SSH KEX 回复解析失败")?
        .to_vec();
    verify_host_key_config(cfg, &host_key_blob)?;
    let shared_secret: Vec<u8> = if let Some(dk) = mlkem_dk {
        if server_public.len() != 1088 + 32 {
            return Err("SSH mlkem768 服务端份额长度无效".into());
        }
        use kem::Decapsulate;
        let ct = ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(
            &server_public[..1088],
        )
        .map_err(|_| "SSH ML-KEM 密文长度无效".to_string())?;
        let mlkem_ss = dk
            .decapsulate(&ct)
            .map_err(|_| "SSH ML-KEM 解封装失败".to_string())?;
        let mut x_bytes = [0u8; 32];
        x_bytes.copy_from_slice(&server_public[1088..]);
        let x_ss =
            x_secret.diffie_hellman(&x25519_dalek::PublicKey::from(x_bytes));
        if !x_ss.was_contributory() {
            return Err("SSH X25519 共享秘密全零（小阶公钥）".into());
        }
        // mlkem768x25519-sha256 规范：K = SHA256(K_PQ || K_CL)
        // （32B），不是 64B 拼接直接作共享秘密；此前拼接形态
        // 与 OpenSSH >=9.9 服务端协商必失败（交换哈希/密钥派生
        // 全错），curve25519 回退掩盖了此 bug。
        mlkem768x25519_shared_secret(&mlkem_ss, x_ss.as_bytes()).to_vec()
    } else {
        if server_public.len() != 32 {
            return Err("SSH curve25519 服务端份额长度无效".into());
        }
        let mut x_bytes = [0u8; 32];
        x_bytes.copy_from_slice(&server_public);
        let x_ss = x_secret
            .diffie_hellman(&x25519_dalek::PublicKey::from(x_bytes));
        if !x_ss.was_contributory() {
            return Err("SSH X25519 共享秘密全零（小阶公钥）".into());
        }
        x_ss.as_bytes().to_vec()
    };
    let mut hash_input = Vec::new();
    hash_input.extend_from_slice(&ssh_string(client_version.as_bytes()));
    hash_input.extend_from_slice(&ssh_string(server_version.as_bytes()));
    hash_input.extend_from_slice(&ssh_string(&kexinit));
    hash_input.extend_from_slice(&ssh_string(&server_kexinit));
    hash_input.extend_from_slice(&ssh_string(&host_key_blob));
    hash_input.extend_from_slice(&ssh_string(&client_public));
    hash_input.extend_from_slice(&ssh_string(&server_public));
    hash_input.extend_from_slice(&ssh_mpint(&shared_secret));
    let exchange_hash = sha2::Sha256::digest(&hash_input).to_vec();
    verify_host_signature(&host_key_blob, &signature_blob, &exchange_hash)?;
    conn.send(&[21]).await?;
    let new_keys = conn.next_packet().await?;
    if new_keys.first() != Some(&21) {
        return Err("SSH 未收到 NEWKEYS".into());
    }
    let derive = |letter: u8, length: usize| -> Vec<u8> {
        let mut input = ssh_mpint(&shared_secret);
        input.extend_from_slice(&exchange_hash);
        input.push(letter);
        input.extend_from_slice(&exchange_hash);
        let mut out = sha2::Sha256::digest(&input).to_vec();
        while out.len() < length {
            let mut more = ssh_mpint(&shared_secret);
            more.extend_from_slice(&exchange_hash);
            more.extend_from_slice(&out);
            out.extend_from_slice(&sha2::Sha256::digest(&more));
        }
        out.truncate(length);
        out
    };
    {
        let mut writer = conn.writer.lock().await;
        // aes-gcm nonce 计数从首个加密包起算（初始 IV 本身），
        // 不是全局包序号；用全局序号 OpenSSH 报 MAC incorrect
        // （真实 sshd 实测）。
        writer.seq = 0;
        writer.cipher = Some(SendCipher {
            iv: derive(0x41, 12).try_into().unwrap(),
            cipher: aes_gcm::Aes128Gcm::new_from_slice(
                &derive(0x43, 16),
            )
            .expect("SSH AES-128 key"),
        });
    }
    conn.reader.seq = 0;
    conn.reader.cipher = Some(RecvCipher {
        iv: derive(0x42, 12).try_into().unwrap(),
        cipher: aes_gcm::Aes128Gcm::new_from_slice(
            &derive(0x44, 16),
        )
        .expect("SSH AES-128 key"),
    });
    Ok(exchange_hash)
}

fn parse_kexinit_lists(packet: &[u8]) -> Option<Vec<String>> {
    let mut cursor = Cursor::new(packet);
    cursor.byte()?;
    if cursor.data.len() < cursor.offset + 16 {
        return None;
    }
    cursor.offset += 16;
    let mut lists = Vec::new();
    for _ in 0..10 {
        lists.push(String::from_utf8_lossy(cursor.string()?).into_owned());
    }
    Some(lists)
}

fn verify_host_key_config(
    cfg: &NodeConfig,
    host_key_blob: &[u8],
) -> Result<(), String> {
    if !cfg.ssh_fingerprint.is_empty() {
        let digest = sha2::Sha256::digest(host_key_blob);
        let actual = format!(
            "SHA256:{}",
            crate::snell::base64_encode(&digest).trim_end_matches('=')
        );
        let expected: Vec<String> = cfg
            .ssh_fingerprint
            .split(',')
            .map(|s| s.trim().trim_end_matches('=').to_string())
            .collect();
        if !expected.contains(&actual) {
            return Err(format!("SSH 主机指纹不匹配：{actual}"));
        }
    }
    if !cfg.ssh_host_key.is_empty() {
        let expected = base64_decode(cfg.ssh_host_key.trim())
            .ok_or("ssh host-key 不是有效 base64")?;
        if expected != host_key_blob {
            return Err("SSH 主机公钥与 host-key 配置不匹配".into());
        }
    }
    Ok(())
}

pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        table[*c as usize] = i as u8;
    }
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for byte in text.bytes() {
        if byte == b'=' || byte.is_ascii_whitespace() {
            continue;
        }
        let value = table[byte as usize];
        if value == 255 {
            return None;
        }
        acc = (acc << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else if content.len() < 256 {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.push((content.len() >> 8) as u8);
        out.push((content.len() & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_integer(data: &[u8]) -> Vec<u8> {
    let mut bytes = data.to_vec();
    while bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        bytes.remove(0);
    }
    if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        bytes.insert(0, 0);
    }
    der_tlv(0x02, &bytes)
}

fn verify_host_signature(
    host_key_blob: &[u8],
    signature_blob: &[u8],
    exchange_hash: &[u8],
) -> Result<(), String> {
    let mut key_cursor = Cursor::new(host_key_blob);
    let algorithm = String::from_utf8_lossy(
        key_cursor.string().ok_or("SSH 主机密钥解析失败")?,
    )
    .into_owned();
    let mut sig_cursor = Cursor::new(signature_blob);
    let sig_algorithm = String::from_utf8_lossy(
        sig_cursor.string().ok_or("SSH 主机签名解析失败")?,
    )
    .into_owned();
    let signature = sig_cursor
        .string()
        .ok_or("SSH 主机签名解析失败")?
        .to_vec();
    match algorithm.as_str() {
        "ssh-ed25519" => {
            let key_data = key_cursor.string().ok_or("SSH 主机密钥解析失败")?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(
                key_data.try_into().map_err(|_| "SSH ed25519 主机密钥长度无效")?,
            )
            .map_err(|_| "SSH ed25519 主机密钥无效".to_string())?;
            let sig = ed25519_dalek::Signature::from_bytes(
                signature
                    .as_slice()
                    .try_into()
                    .map_err(|_| "SSH ed25519 签名长度无效")?,
            );
            use ed25519_dalek::Verifier;
            key.verify(exchange_hash, &sig)
                .map_err(|_| "SSH 主机签名校验失败（ed25519）".to_string())
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" => {
            key_cursor.string(); // curve name
            let point = key_cursor.string().ok_or("SSH ECDSA 主机密钥解析失败")?;
            let mut inner = Cursor::new(&signature);
            let r = inner.string().ok_or("SSH ECDSA 签名解析失败")?;
            let s = inner.string().ok_or("SSH ECDSA 签名解析失败")?;
            let size = if algorithm.ends_with("256") { 32 } else { 48 };
            let pad = |value: &[u8]| -> Vec<u8> {
                let mut bytes = value.to_vec();
                while bytes.len() > size && bytes[0] == 0 {
                    bytes.remove(0);
                }
                while bytes.len() < size {
                    bytes.insert(0, 0);
                }
                bytes
            };
            let mut raw = pad(r);
            raw.extend_from_slice(&pad(s));
            let alg: &'static dyn ring::signature::VerificationAlgorithm =
                if size == 32 {
                    &ring::signature::ECDSA_P256_SHA256_FIXED
                } else {
                    &ring::signature::ECDSA_P384_SHA384_FIXED
                };
            ring::signature::UnparsedPublicKey::new(alg, point)
                .verify(exchange_hash, &raw)
                .map_err(|_| "SSH 主机签名校验失败（ecdsa）".to_string())
        }
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => {
            let e = key_cursor.string().ok_or("SSH RSA 主机密钥解析失败")?;
            let n = key_cursor.string().ok_or("SSH RSA 主机密钥解析失败")?;
            // SubjectPublicKeyInfo DER for ring.
            let mut rsa_body = der_integer(n);
            rsa_body.extend_from_slice(&der_integer(e));
            let rsa_seq = der_tlv(0x30, &rsa_body);
            let mut bit_string = vec![0u8];
            bit_string.extend_from_slice(&rsa_seq);
            let mut alg_id = der_tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
            );
            alg_id.extend_from_slice(&der_tlv(0x05, &[]));
            let mut spki_body = der_tlv(0x30, &alg_id);
            spki_body.extend_from_slice(&der_tlv(0x03, &bit_string));
            let spki = der_tlv(0x30, &spki_body);
            let alg: &'static dyn ring::signature::VerificationAlgorithm =
                match sig_algorithm.as_str() {
                    "rsa-sha2-512" => {
                        &ring::signature::RSA_PKCS1_2048_8192_SHA512
                    }
                    "rsa-sha2-256" => {
                        &ring::signature::RSA_PKCS1_2048_8192_SHA256
                    }
                    _ => &ring::signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
                };
            ring::signature::UnparsedPublicKey::new(alg, &spki)
                .verify(exchange_hash, &signature)
                .map_err(|_| "SSH 主机签名校验失败（rsa）".to_string())
        }
        other => Err(format!(
            "SSH 主机密钥算法不支持：{other}（支持 ed25519/ecdsa-256/384/rsa）"
        )),
    }
}

// MARK: 认证

async fn authenticate(
    conn: &mut SshConn,
    cfg: &NodeConfig,
    session_id: &[u8],
) -> Result<(), String> {
    if !cfg.ssh_private_key.is_empty() {
        return authenticate_with_key(conn, cfg, session_id).await;
    }
    if cfg.password.is_empty() {
        return Err("ssh 节点缺少 password/private-key".into());
    }
    // 先 password，失败且服务端提供 keyboard-interactive
    // 时用密码应答（PAM 类 sshd 常见）。
    let mut request = vec![50u8];
    request.extend_from_slice(&ssh_string(cfg.username.as_bytes()));
    request.extend_from_slice(&ssh_string(b"ssh-connection"));
    request.extend_from_slice(&ssh_string(b"password"));
    request.push(0);
    request.extend_from_slice(&ssh_string(cfg.password.as_bytes()));
    conn.send(&request).await?;
    let reply = conn.next_packet().await?;
    match reply.first() {
        Some(52) => Ok(()),
        Some(51) => {
            let mut cursor = Cursor::new(&reply);
            cursor.byte();
            let methods = cursor
                .string()
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .unwrap_or_default();
            if methods.split(',').any(|m| m == "keyboard-interactive") {
                authenticate_keyboard_interactive(conn, cfg).await
            } else {
                Err(format!(
                    "SSH 密码认证失败（服务端可继续的方法：{methods}）"
                ))
            }
        }
        Some(60) => authenticate_keyboard_interactive(conn, cfg).await,
        _ => Err("SSH 密码认证失败".into()),
    }
}

async fn authenticate_keyboard_interactive(
    conn: &mut SshConn,
    cfg: &NodeConfig,
) -> Result<(), String> {
    let mut request = vec![50u8];
    request.extend_from_slice(&ssh_string(cfg.username.as_bytes()));
    request.extend_from_slice(&ssh_string(b"ssh-connection"));
    request.extend_from_slice(&ssh_string(b"keyboard-interactive"));
    request.extend_from_slice(&ssh_string(b"")); // language
    request.extend_from_slice(&ssh_string(b"")); // submethods
    conn.send(&request).await?;
    loop {
        let reply = conn.next_packet().await?;
        match reply.first() {
            Some(52) => return Ok(()),
            Some(60) => {
                // info request: name, instruction, language,
                // num-prompts, [prompt, echo]*
                let mut cursor = Cursor::new(&reply);
                cursor.byte();
                cursor.string();
                cursor.string();
                cursor.string();
                let prompts = cursor.uint32().unwrap_or(0);
                let mut response = vec![61u8];
                response.extend_from_slice(&prompts.to_be_bytes());
                for _ in 0..prompts {
                    cursor.string();
                    cursor.boolean();
                    response.extend_from_slice(
                        &ssh_string(cfg.password.as_bytes()),
                    );
                }
                conn.send(&response).await?;
            }
            _ => return Err("SSH keyboard-interactive 认证失败".into()),
        }
    }
}

struct PrivateKey {
    algorithm: String,
    public_blob: Vec<u8>,
    sign: Box<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send>,
}

async fn authenticate_with_key(
    conn: &mut SshConn,
    cfg: &NodeConfig,
    session_id: &[u8],
) -> Result<(), String> {
    let key = parse_openssh_private_key(&cfg.ssh_private_key)?;
    let mut query = vec![50u8];
    query.extend_from_slice(&ssh_string(cfg.username.as_bytes()));
    query.extend_from_slice(&ssh_string(b"ssh-connection"));
    query.extend_from_slice(&ssh_string(b"publickey"));
    query.push(0);
    query.extend_from_slice(&ssh_string(key.algorithm.as_bytes()));
    query.extend_from_slice(&ssh_string(&key.public_blob));
    conn.send(&query).await?;
    let reply = conn.next_packet().await?;
    if reply.first() != Some(&60) {
        return Err("SSH 公钥被服务端拒绝".into());
    }
    let mut request = vec![50u8];
    request.extend_from_slice(&ssh_string(cfg.username.as_bytes()));
    request.extend_from_slice(&ssh_string(b"ssh-connection"));
    request.extend_from_slice(&ssh_string(b"publickey"));
    request.push(1);
    request.extend_from_slice(&ssh_string(key.algorithm.as_bytes()));
    request.extend_from_slice(&ssh_string(&key.public_blob));
    let mut signed = ssh_string(session_id);
    signed.extend_from_slice(&request);
    let signature = (key.sign)(&signed)?;
    let mut signature_blob = ssh_string(key.algorithm.as_bytes());
    signature_blob.extend_from_slice(&ssh_string(&signature));
    request.extend_from_slice(&ssh_string(&signature_blob));
    conn.send(&request).await?;
    let reply = conn.next_packet().await?;
    if reply.first() == Some(&52) {
        Ok(())
    } else {
        Err("SSH 私钥认证失败".into())
    }
}

fn parse_openssh_private_key(text: &str) -> Result<PrivateKey, String> {
    let raw = if text.contains("BEGIN OPENSSH PRIVATE KEY") {
        let b64: String = text
            .lines()
            .filter(|line| !line.contains("-----"))
            .collect();
        base64_decode(&b64).ok_or("OpenSSH 私钥 base64 解码失败")?
    } else {
        base64_decode(text.trim()).unwrap_or_else(|| text.as_bytes().to_vec())
    };
    let magic = b"openssh-key-v1\0";
    if !raw.starts_with(magic) {
        return Err("仅支持 OpenSSH 格式私钥（openssh-key-v1）".into());
    }
    let mut cursor = Cursor::new(&raw);
    cursor.offset = magic.len();
    let cipher = cursor.string().ok_or("OpenSSH 私钥解析失败")?.to_vec();
    let kdf = cursor.string().ok_or("OpenSSH 私钥解析失败")?.to_vec();
    cursor.string().ok_or("OpenSSH 私钥解析失败")?;
    let count = cursor.uint32().ok_or("OpenSSH 私钥解析失败")?;
    if count < 1 {
        return Err("OpenSSH 私钥解析失败".into());
    }
    let public_blob = cursor
        .string()
        .ok_or("OpenSSH 私钥解析失败")?
        .to_vec();
    let private_section = cursor
        .string()
        .ok_or("OpenSSH 私钥解析失败")?
        .to_vec();
    if cipher != b"none" || kdf != b"none" {
        return Err(
            "加密的 OpenSSH 私钥未支持，请使用未加密私钥".into(),
        );
    }
    let mut priv_cursor = Cursor::new(&private_section);
    let check1 = priv_cursor.uint32().ok_or("OpenSSH 私钥解析失败")?;
    let check2 = priv_cursor.uint32().ok_or("OpenSSH 私钥解析失败")?;
    if check1 != check2 {
        return Err("OpenSSH 私钥校验字不符（文件损坏）".into());
    }
    let algorithm = String::from_utf8_lossy(
        priv_cursor.string().ok_or("OpenSSH 私钥算法解析失败")?,
    )
    .into_owned();
    match algorithm.as_str() {
        "ssh-ed25519" => {
            priv_cursor.string();
            let private = priv_cursor
                .string()
                .ok_or("ed25519 私钥解析失败")?
                .to_vec();
            if private.len() < 32 {
                return Err("ed25519 私钥解析失败".into());
            }
            let seed: [u8; 32] = private[..32].try_into().unwrap();
            let key = ed25519_dalek::SigningKey::from_bytes(&seed);
            Ok(PrivateKey {
                algorithm,
                public_blob,
                sign: Box::new(move |msg| {
                    use ed25519_dalek::Signer;
                    Ok(key.sign(msg).to_bytes().to_vec())
                }),
            })
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" => {
            priv_cursor.string(); // curve
            let point = priv_cursor
                .string()
                .ok_or("ecdsa 私钥解析失败")?
                .to_vec();
            let scalar = priv_cursor
                .string()
                .ok_or("ecdsa 私钥解析失败")?
                .to_vec();
            let size = if algorithm.ends_with("256") { 32 } else { 48 };
            let mut scalar_bytes = scalar;
            while scalar_bytes.len() > size && scalar_bytes[0] == 0 {
                scalar_bytes.remove(0);
            }
            while scalar_bytes.len() < size {
                scalar_bytes.insert(0, 0);
            }
            // PKCS#8 DER for ring EcdsaKeyPair.
            let curve_oid: &[u8] = if size == 32 {
                &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
            } else {
                &[0x2b, 0x81, 0x04, 0x00, 0x22]
            };
            let mut ec_body = der_integer(&[1]);
            ec_body.extend_from_slice(&der_tlv(0x04, &scalar_bytes));
            let mut bit_string = vec![0u8];
            bit_string.extend_from_slice(&point);
            ec_body.extend_from_slice(&der_tlv(
                0xa1,
                &der_tlv(0x03, &bit_string),
            ));
            let ec_seq = der_tlv(0x30, &ec_body);
            let mut alg_id = der_tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01],
            );
            alg_id.extend_from_slice(&der_tlv(0x06, curve_oid));
            let mut pkcs8_body = der_integer(&[0]);
            pkcs8_body.extend_from_slice(&der_tlv(0x30, &alg_id));
            pkcs8_body.extend_from_slice(&der_tlv(0x04, &ec_seq));
            let pkcs8 = der_tlv(0x30, &pkcs8_body);
            let alg: &'static ring::signature::EcdsaSigningAlgorithm =
                if size == 32 {
                    &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING
                } else {
                    &ring::signature::ECDSA_P384_SHA384_FIXED_SIGNING
                };
            let rng = ring::rand::SystemRandom::new();
            let key_pair =
                ring::signature::EcdsaKeyPair::from_pkcs8(alg, &pkcs8, &rng)
                    .map_err(|_| "ecdsa 私钥构造失败".to_string())?;
            Ok(PrivateKey {
                algorithm,
                public_blob,
                sign: Box::new(move |msg| {
                    let rng = ring::rand::SystemRandom::new();
                    let sig = key_pair
                        .sign(&rng, msg)
                        .map_err(|_| "ecdsa 签名失败".to_string())?;
                    let raw = sig.as_ref();
                    let mut blob = ssh_mpint(&raw[..size]);
                    blob.extend_from_slice(&ssh_mpint(&raw[size..]));
                    Ok(blob)
                }),
            })
        }
        "ssh-rsa" => {
            let n = priv_cursor.string().ok_or("rsa 私钥解析失败")?.to_vec();
            let e = priv_cursor.string().ok_or("rsa 私钥解析失败")?.to_vec();
            let d = priv_cursor.string().ok_or("rsa 私钥解析失败")?.to_vec();
            let iqmp =
                priv_cursor.string().ok_or("rsa 私钥解析失败")?.to_vec();
            let p = priv_cursor.string().ok_or("rsa 私钥解析失败")?.to_vec();
            let q = priv_cursor.string().ok_or("rsa 私钥解析失败")?.to_vec();
            let dp = big_mod(&d, &minus_one(&p));
            let dq = big_mod(&d, &minus_one(&q));
            let mut body = der_integer(&[0]);
            for value in [&n, &e, &d, &p, &q, &dp, &dq, &iqmp] {
                body.extend_from_slice(&der_integer(value));
            }
            let der = der_tlv(0x30, &body);
            let key_pair = ring::signature::RsaKeyPair::from_der(&der)
                .map_err(|_| "rsa 私钥构造失败".to_string())?;
            Ok(PrivateKey {
                algorithm: "rsa-sha2-256".into(),
                public_blob,
                sign: Box::new(move |msg| {
                    let rng = ring::rand::SystemRandom::new();
                    let mut sig = vec![0u8; key_pair.public().modulus_len()];
                    key_pair
                        .sign(
                            &ring::signature::RSA_PKCS1_SHA256,
                            &rng,
                            msg,
                            &mut sig,
                        )
                        .map_err(|_| "rsa 签名失败".to_string())?;
                    Ok(sig)
                }),
            })
        }
        other => Err(format!(
            "OpenSSH 私钥算法不支持：{other}（支持 ed25519/ecdsa-256/384/rsa）"
        )),
    }
}

fn minus_one(data: &[u8]) -> Vec<u8> {
    let mut bytes = data.to_vec();
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] > 0 {
            bytes[i] -= 1;
            break;
        }
        bytes[i] = 0xFF;
    }
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes.remove(0);
    }
    bytes
}

/// 大端大数取模（逐位长除法，RSA 私钥尺寸足够快）。
fn big_mod(a: &[u8], m: &[u8]) -> Vec<u8> {
    fn compare(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
        let a: Vec<u8> = a.iter().copied().skip_while(|x| *x == 0).collect();
        let b: Vec<u8> = b.iter().copied().skip_while(|x| *x == 0).collect();
        a.len().cmp(&b.len()).then_with(|| a.cmp(&b))
    }
    fn subtract(a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut out = a.to_vec();
        let mut borrow = 0i32;
        let mut i = a.len() as i32 - 1;
        let mut j = b.len() as i32 - 1;
        while i >= 0 {
            let sub = if j >= 0 { b[j as usize] as i32 } else { 0 };
            let mut value = out[i as usize] as i32 - sub - borrow;
            if value < 0 {
                value += 256;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out[i as usize] = value as u8;
            i -= 1;
            j -= 1;
        }
        while out.len() > 1 && out[0] == 0 {
            out.remove(0);
        }
        out
    }
    let mut remainder: Vec<u8> = Vec::new();
    for byte in a {
        for bit in (0..8).rev() {
            // remainder <<= 1
            let mut carry = 0u8;
            for b in remainder.iter_mut().rev() {
                let new_carry = *b >> 7;
                *b = (*b << 1) | carry;
                carry = new_carry;
            }
            if carry != 0 {
                remainder.insert(0, carry);
            }
            if (byte >> bit) & 1 == 1 {
                if remainder.is_empty() {
                    remainder = vec![1];
                } else {
                    let last = remainder.len() - 1;
                    remainder[last] |= 1;
                }
            }
            if compare(&remainder, m) != std::cmp::Ordering::Less {
                remainder = subtract(&remainder, m);
            }
        }
    }
    if remainder.is_empty() {
        vec![0]
    } else {
        remainder
    }
}

// MARK: 通道

async fn open_channel(
    conn: &mut SshConn,
    target_host: &str,
    target_port: u16,
) -> Result<ChannelInfo, String> {
    let mut request = vec![90u8];
    request.extend_from_slice(&ssh_string(b"direct-tcpip"));
    request.extend_from_slice(&0u32.to_be_bytes()); // sender channel
    request.extend_from_slice(&(2 * 1024 * 1024u32).to_be_bytes());
    request.extend_from_slice(&32768u32.to_be_bytes());
    request.extend_from_slice(&ssh_string(target_host.as_bytes()));
    request.extend_from_slice(&(target_port as u32).to_be_bytes());
    request.extend_from_slice(&ssh_string(b"127.0.0.1"));
    request.extend_from_slice(&0u32.to_be_bytes());
    conn.send(&request).await?;
    let reply = conn.next_packet().await?;
    if reply.first() != Some(&91) {
        return Err(format!(
            "SSH direct-tcpip 通道打开失败（目标 {target_host}:{target_port}）"
        ));
    }
    let mut cursor = Cursor::new(&reply);
    cursor.byte();
    cursor.uint32();
    Ok(ChannelInfo {
        remote_channel: cursor.uint32().unwrap_or(0),
        remote_window: cursor.uint32().unwrap_or(0),
        remote_max_packet: cursor.uint32().unwrap_or(32768),
    })
}

struct SshShared {
    remote_window: Mutex<u32>,
    notify: tokio::sync::Notify,
}

struct SshReadHalf {
    conn: SshConn,
    remote_channel: u32,
    shared: Arc<SshShared>,
    finished: bool,
}

impl ChunkReadHalf for SshReadHalf {
    fn read_chunk(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, String>> + Send + '_>>
    {
        Box::pin(async move {
            if self.finished {
                return Ok(None);
            }
            loop {
                let packet = self.conn.next_packet().await?;
                let mut cursor = Cursor::new(&packet);
                let Some(kind) = cursor.byte() else { continue };
                match kind {
                    94 | 95 => {
                        cursor.uint32();
                        if kind == 95 {
                            cursor.uint32();
                        }
                        let Some(data) = cursor.string() else {
                            continue;
                        };
                        let data = Bytes::copy_from_slice(data);
                        // 窗口补充。
                        let mut adjust = vec![93u8];
                        adjust.extend_from_slice(
                            &self.remote_channel.to_be_bytes(),
                        );
                        adjust.extend_from_slice(
                            &(data.len() as u32).to_be_bytes(),
                        );
                        let _ = self.conn.send(&adjust).await;
                        if !data.is_empty() {
                            return Ok(Some(data));
                        }
                    }
                    93 => {
                        cursor.uint32();
                        if let Some(add) = cursor.uint32() {
                            let mut window =
                                self.shared.remote_window.lock().unwrap();
                            *window = window.saturating_add(add);
                            drop(window);
                            self.shared.notify.notify_waiters();
                        }
                    }
                    96 | 97 => {
                        self.finished = true;
                        if kind == 97 {
                            let mut close = vec![97u8];
                            close.extend_from_slice(
                                &self.remote_channel.to_be_bytes(),
                            );
                            let _ = self.conn.send(&close).await;
                        }
                        return Ok(None);
                    }
                    _ => continue,
                }
            }
        })
    }
}

struct SshWriteHalf {
    writer: Arc<tokio::sync::Mutex<SshWriter>>,
    remote_channel: u32,
    remote_max_packet: u32,
    shared: Arc<SshShared>,
    closed: bool,
}

impl ChunkWriteHalf for SshWriteHalf {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if self.closed {
                return Err("SSH 写方向已关闭".into());
            }
            let mut offset = 0;
            while offset < data.len() {
                let window = *self.shared.remote_window.lock().unwrap();
                if window == 0 {
                    // 等窗口补充（读半部收到 93 时唤醒）。
                    tokio::time::timeout(
                        Duration::from_secs(30),
                        self.shared.notify.notified(),
                    )
                    .await
                    .map_err(|_| "SSH 通道窗口等待超时".to_string())?;
                    continue;
                }
                let size = (data.len() - offset)
                    .min(self.remote_max_packet.max(1) as usize)
                    .min(window as usize);
                let mut packet = vec![94u8];
                packet.extend_from_slice(&self.remote_channel.to_be_bytes());
                packet.extend_from_slice(
                    &ssh_string(&data[offset..offset + size]),
                );
                self.writer.lock().await.send_packet(&packet).await?;
                *self.shared.remote_window.lock().unwrap() -= size as u32;
                offset += size;
            }
            Ok(())
        })
    }
    fn close_write(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if !self.closed {
                self.closed = true;
                let mut eof = vec![96u8];
                eof.extend_from_slice(&self.remote_channel.to_be_bytes());
                let _ = self.writer.lock().await.send_packet(&eof).await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem768x25519_shared_secret_is_sha256_of_concat() {
        // 固定向量：SHA256(0x01*32 || 0x02*32)，顺序不可交换。
        let got = mlkem768x25519_shared_secret(&[1u8; 32], &[2u8; 32]);
        let mut hasher = sha2::Sha256::new();
        hasher.update([1u8; 32]);
        hasher.update([2u8; 32]);
        assert_eq!(got, <[u8; 32]>::from(hasher.finalize()));
        assert_ne!(
            got,
            mlkem768x25519_shared_secret(&[2u8; 32], &[1u8; 32])
        );
        // 长度必须 32（mpint 编码与密钥派生按此），非 64 拼接。
        assert_eq!(got.len(), 32);
    }
}
