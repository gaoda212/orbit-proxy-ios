//! QUIC 协议节点配置：Swift 侧把 ProxyNode 序列化为 JSON 经 FFI
//! 传入，Rust 侧严格解析（未知字段明确报错，不静默忽略）。

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolKind {
    Hysteria2,
    Tuic,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: u16,
    /// Hysteria2 端口跳跃范围 [start, end]（含端点）；连接时在
    /// 范围内随机选端口。连接中途跳跃未实现（见 README）。
    #[serde(default)]
    pub port_range: Option<[u16; 2]>,
    #[serde(default)]
    pub password: String,
    /// TUIC UUID（带连字符或 32 hex）。
    #[serde(default)]
    pub uuid: String,
    /// TLS SNI；空则用 host。
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub skip_cert_verify: bool,
    /// Hysteria2 pinSHA256：叶子证书 SHA-256（hex，可带冒号）。
    #[serde(default)]
    pub pin_sha256: String,
    #[serde(default)]
    pub alpn: Vec<String>,
    /// Hysteria2 obfs 类型："" 或 "salamander"；其余明确报错。
    #[serde(default)]
    pub obfs: String,
    #[serde(default)]
    pub obfs_password: String,
    /// 带宽（bytes/s），0=未知。down 经 Hysteria-CC-RX 广告；
    /// 本地发送整形（Brutal）未实现，见 README。
    #[serde(default)]
    pub up_bps: u64,
    #[serde(default)]
    pub down_bps: u64,
    /// 拥塞控制：""/"cubic"/"bbr"；其余明确报错。
    #[serde(default)]
    pub cc: String,
    /// TUIC UDP 模式："native"（QUIC datagram，默认）或
    /// "quic"（单向流）；其余明确报错。
    #[serde(default)]
    pub udp_relay_mode: String,
    /// TUIC 心跳间隔秒，0=不发。
    #[serde(default)]
    pub heartbeat_secs: u64,
}

impl NodeConfig {
    pub fn parse(json: &str) -> Result<Self, String> {
        let cfg: NodeConfig =
            serde_json::from_str(json).map_err(|e| format!("节点配置 JSON 无效：{e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.host.is_empty() {
            return Err("节点缺少 host".into());
        }
        if self.port == 0 && self.port_range.is_none() {
            return Err("节点缺少有效 port".into());
        }
        if let Some([start, end]) = self.port_range {
            if start == 0 || end < start {
                return Err(format!("port_range 无效：{start}-{end}"));
            }
        }
        match self.cc.to_ascii_lowercase().as_str() {
            "" | "cubic" | "bbr" => {}
            other => return Err(format!("cc={other} 未实现（支持 cubic/bbr）")),
        }
        match self.protocol {
            ProtocolKind::Hysteria2 => {
                if self.password.is_empty() {
                    return Err("hysteria2 节点缺少 password".into());
                }
                match self.obfs.to_ascii_lowercase().as_str() {
                    "" => {}
                    "salamander" => {
                        if self.obfs_password.len() < 4 {
                            return Err(
                                "salamander obfs-password 至少 4 字节".into()
                            );
                        }
                    }
                    other => {
                        return Err(format!(
                            "hysteria2 obfs={other} 未实现（支持 salamander）"
                        ))
                    }
                }
                if !self.pin_sha256.is_empty()
                    && parse_pin_sha256(&self.pin_sha256).is_none()
                {
                    return Err("pinSHA256 应为 32 字节证书哈希的 hex".into());
                }
            }
            ProtocolKind::Tuic => {
                if parse_uuid(&self.uuid).is_none() {
                    return Err("tuic 节点缺少有效 uuid".into());
                }
                if self.password.is_empty() {
                    return Err("tuic 节点缺少 password".into());
                }
                if !self.obfs.is_empty() {
                    return Err("tuic 不支持 obfs 参数".into());
                }
                match self.udp_relay_mode.to_ascii_lowercase().as_str() {
                    "" | "native" | "quic" => {}
                    other => {
                        return Err(format!(
                            "tuic udp-relay-mode={other} 未实现（支持 native/quic）"
                        ))
                    }
                }
            }
        }
        Ok(())
    }

    pub fn server_name(&self) -> &str {
        if self.sni.is_empty() {
            &self.host
        } else {
            &self.sni
        }
    }

    pub fn alpn_list(&self) -> Vec<Vec<u8>> {
        if self.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            self.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
        }
    }

    /// 连接用端口：port_range 存在时在范围内随机选（端口跳跃的
    /// 建连侧实现；已建立连接不中途跳跃）。
    pub fn connect_port(&self) -> u16 {
        if let Some([start, end]) = self.port_range {
            let span = (end - start) as u32 + 1;
            let r = crate::random_u32() % span;
            start + r as u16
        } else {
            self.port
        }
    }
}

pub fn parse_uuid(raw: &str) -> Option<[u8; 16]> {
    let hex: String = raw.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn parse_pin_sha256(raw: &str) -> Option<[u8; 32]> {
    let hex: String = raw.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}
