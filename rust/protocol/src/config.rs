//! QUIC 协议节点配置：Swift 侧把 ProxyNode 序列化为 JSON 经 FFI
//! 传入，Rust 侧严格解析（未知字段明确报错，不静默忽略）。

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolKind {
    #[default]
    Hysteria2,
    Tuic,
    Snell,
    Wireguard,
    Tailscale,
    Trusttunnel,
    Masque,
    Vless,
    Ss,
    Trojan,
    Vmess,
    /// 仅作 underlying-proxy 前置（SOCKS5 / HTTP CONNECT）。
    Socks5,
    Http,
}

/// WireGuard peer（Surge [WireGuard] 段 peer=(...) 或内联参数）。
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WgPeerConfig {
    pub public_key: String,
    #[serde(default)]
    pub preshared_key: String,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub endpoint: String,
    /// persistent-keepalive 秒，0=关。
    #[serde(default)]
    pub keepalive: u64,
    /// WARP 等服务的 reserved 字节 client-id（3 字节，斜杠十进制
    /// 由 Swift 归一为 hex 6 字符）；空=标准 WireGuard。
    #[serde(default)]
    pub client_id: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub protocol: ProtocolKind,
    /// WireGuard 无 host/port（endpoint 在 peers 内）。
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    /// Hysteria2 端口跳跃范围 [start, end]（含端点）；建连
    /// 随机选端口，连接中途按 port_hopping_interval
    /// （0=30s）换目的端口（quic_client PortHoppingSocket）。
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
    /// up 作 Brutal 固定速率（cc=brutal 或 cc 空且 up>0）。
    #[serde(default)]
    pub up_bps: u64,
    #[serde(default)]
    pub down_bps: u64,
    /// 拥塞控制：""/"cubic"/"bbr"/"reno"/"brutal"；其余报错。
    #[serde(default)]
    pub cc: String,
    /// ECH：true 时 GREASE；ech_config_list 非空时真 ECH。
    #[serde(default)]
    pub ech: bool,
    #[serde(default)]
    pub ech_config_list: String,
    /// TUIC reduce-rtt / 0-RTT early data。
    #[serde(default)]
    pub zero_rtt: bool,
    /// TUIC UDP 模式："native"（QUIC datagram，默认）或
    /// "quic"（单向流）；其余明确报错。
    #[serde(default)]
    pub udp_relay_mode: String,
    /// TUIC 心跳间隔秒，0=不发。
    #[serde(default)]
    pub heartbeat_secs: u64,
    // MARK: Snell（批次 C）
    /// Snell PSK（原始 UTF-8，不做 base64 解码）。
    #[serde(default)]
    pub psk: String,
    /// Snell version：4/5 同线格式；6 外层整形未确认，连接时
    /// 明确报错（见 snell.rs 文件头）。缺省 0 视为未声明。
    #[serde(default)]
    pub snell_version: u32,
    #[serde(default)]
    pub obfs_host: String,
    #[serde(default)]
    pub obfs_uri: String,
    #[serde(default)]
    pub reuse: bool,
    /// Snell UDP 转发端口（0=与 TCP 同端口）。
    #[serde(default)]
    pub udp_port: u16,
    /// Snell v6 mode：default/unshaped/unsafe-raw（仅 v6）。
    #[serde(default)]
    pub mode: String,
    // MARK: WireGuard（批次 C）
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub self_ip: String,
    #[serde(default)]
    pub self_ip_v6: String,
    /// 隧道内 DNS 服务器（IP 字面量列表）。
    #[serde(default)]
    pub dns_servers: Vec<String>,
    /// 隧道 MTU，0=默认 1280。
    #[serde(default)]
    pub mtu: u32,
    #[serde(default)]
    pub peers: Vec<WgPeerConfig>,
    /// allow-peer-access：peer 入站 TCP 转发到本机同端口服务。
    #[serde(default)]
    pub wg_allow_peer_access: bool,
    #[serde(default)]
    pub wg_peer_ports: Vec<u16>,
    #[serde(default)]
    pub wg_listen_port: u16,
    // MARK: TrustTunnel（批次 D）
    /// TrustTunnel Basic 认证用户名（password 复用上方字段）。
    #[serde(default)]
    pub username: String,
    /// TrustTunnel 传输："http2"（默认）或 "http3"。
    #[serde(default)]
    pub tt_protocol: String,
    /// TrustTunnel UDP 多路复用开关（默认开；关时 UDP 明确报错）。
    #[serde(default = "default_true")]
    pub tt_udp: bool,
    /// tt:// certificate 标签的 DER 链（base64）；非空时叶子证书
    /// 须与链首 DER 完全一致（pinning），见 trusttunnel.rs。
    #[serde(default)]
    pub cert_der_b64: String,
    /// 多 endpoint 地址（host:port 列表）故障转移。
    #[serde(default)]
    pub tt_addresses: Vec<String>,
    #[serde(default)]
    pub tt_anti_dpi: bool,
    #[serde(default)]
    pub tt_client_random_prefix: String,
    #[serde(default)]
    pub tt_client_random_auth_key: String,
    #[serde(default)]
    pub tt_subscription_url: String,
    #[serde(default)]
    pub tt_dns_upstreams: Vec<String>,
    // MARK: MASQUE
    /// port-hopping 端口列表（分号列表由 Swift 归一）。
    #[serde(default)]
    pub port_hopping: Vec<u16>,
    /// port-hopping-interval 秒，0=默认 30。
    #[serde(default)]
    pub port_hopping_interval: u64,
    // MARK: Tailscale（批次 D，客户端子集）
    #[serde(default)]
    pub auth_key: String,
    /// 控制面 URL；空 = https://controlplane.tailscale.com。
    /// Headscale 等兼容服务填其 https URL。
    #[serde(default)]
    pub control_url: String,
    #[serde(default)]
    pub hostname: String,
    /// 接受子网路由（AllowedIPs 非默认路由部分）。
    #[serde(default)]
    pub accept_routes: bool,
    /// 出口节点选择器："" / "none" / "auto" / 名称 / IP / StableID。
    #[serde(default)]
    pub exit_node: String,
    /// 强制只走 DERP 中继（不做直连 UDP/STUN/disco）。
    #[serde(default)]
    pub derp_only: bool,
    /// 通告子网路由 / 出口节点 / 入站访问：本子集未实现，
    /// 配置出现时明确报错（见 tailscale::validate_config）。
    #[serde(default)]
    pub advertise_routes: Vec<String>,
    #[serde(default)]
    pub advertise_exit_node: bool,
    #[serde(default)]
    pub allow_peer_access: bool,
    /// 稳定身份私钥（machine/node/disco，base64 或 64 hex，
    /// 可带 privkey: 前缀）；全空则每次引擎启动生成新身份
    /// 重新注册（auth key 须可复用，见 README 限制）。
    #[serde(default)]
    pub machine_key: String,
    #[serde(default)]
    pub node_key: String,
    #[serde(default)]
    pub disco_key: String,
    #[serde(default)]
    pub ephemeral: bool,
    /// interactive-login：无 auth key 注册，等待用户打开 AuthURL 批准。
    #[serde(default)]
    pub interactive_login: bool,
    /// 注册时请求标签（tag:...），需 auth key/ACL 允许。
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub prefer_ipv6: bool,
    /// 直连 UDP 本地端口，0=随机。
    #[serde(default)]
    pub listen_port: u16,
    // MARK: VLESS REALITY（完整握手，reality_tls.rs）
    /// REALITY 服务端静态公钥 pbk（base64url 32 字节）。
    #[serde(default)]
    pub reality_pbk: String,
    /// REALITY shortId sid（偶数 hex ≤16，可空）。
    #[serde(default)]
    pub reality_sid: String,
    /// REALITY spiderX spx（认证失败时爬虫路径，可空）。
    #[serde(default)]
    pub reality_spx: String,
    /// REALITY 指纹 fp（chrome/firefox/safari/ios/android/
    /// edge/360/qq/random/randomized，空=chrome）。
    #[serde(default)]
    pub reality_fp: String,
    /// VLESS flow："" 或 "xtls-rprx-vision"。
    #[serde(default)]
    pub flow: String,
    /// 传输："" / "tcp" / "grpc"（VLESS REALITY gRPC 组合）。
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub grpc_service_name: String,
    /// gRPC mode："" / "gun" / "multi"。
    #[serde(default)]
    pub grpc_mode: String,
    /// gRPC gzip 压缩协商（grpc-encoding: gzip）。
    #[serde(default)]
    pub grpc_compression: bool,
    // MARK: SS / Trojan / VMess（Rust 迁移，shadowsocks.rs /
    // trojan_vmess.rs；Swift 实现保留作未编入 Rust 时回退）
    /// SS encrypt-method（aes-256-gcm / 2022-blake3-* 等）。
    #[serde(default)]
    pub ss_method: String,
    #[serde(default)]
    pub ss_plugin: String,
    #[serde(default)]
    pub ss_plugin_opts: String,
    /// Trojan/VMess 传输细节：ws 路径/Host 头。
    #[serde(default)]
    pub ws_path: String,
    #[serde(default)]
    pub ws_host: String,
    /// Trojan/VMess security：""/none/tls。
    #[serde(default)]
    pub security: String,
    /// VMess 加密：aes-128-gcm/chacha20-poly1305/none。
    #[serde(default)]
    pub vmess_security: String,
    #[serde(default)]
    pub alter_id: u32,
    /// underlying-proxy 前置节点（嵌套配置，深度上限 4，
    /// 见 chain.rs）。TCP 类 Rust 协议经前置建连。
    #[serde(default)]
    pub underlying: Option<Box<NodeConfig>>,
}

fn default_true() -> bool {
    true
}

impl NodeConfig {
    pub fn parse(json: &str) -> Result<Self, String> {
        let cfg: NodeConfig =
            serde_json::from_str(json).map_err(|e| format!("节点配置 JSON 无效：{e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !matches!(
            self.protocol,
            ProtocolKind::Wireguard | ProtocolKind::Tailscale
        ) {
            if self.host.is_empty() {
                return Err("节点缺少 host".into());
            }
            if self.port == 0 && self.port_range.is_none() {
                return Err("节点缺少有效 port".into());
            }
        }
        if let Some([start, end]) = self.port_range {
            if start == 0 || end < start {
                return Err(format!("port_range 无效：{start}-{end}"));
            }
        }
        match self.cc.to_ascii_lowercase().as_str() {
            "" | "cubic" | "bbr" | "brutal" | "reno" => {}
            other => {
                return Err(format!(
                    "cc={other} 未实现（支持 cubic/bbr/brutal/reno）"
                ))
            }
        }
        match self.protocol {
            ProtocolKind::Hysteria2 => {
                if self.password.is_empty() {
                    return Err("hysteria2 节点缺少 password".into());
                }
                match self.obfs.to_ascii_lowercase().as_str() {
                    "" => {}
                    "salamander" | "gecko" => {
                        if self.obfs_password.len() < 4 {
                            return Err(
                                "obfs-password 至少 4 字节".into()
                            );
                        }
                    }
                    other => {
                        return Err(format!(
                            "hysteria2 obfs={other} 未实现（支持 salamander/gecko）"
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
            ProtocolKind::Snell => {
                if self.psk.is_empty() {
                    return Err("snell 节点缺少 psk".into());
                }
                match self.snell_version {
                    4 | 5 => {
                        if !self.mode.is_empty() {
                            return Err(
                                "snell mode 仅 v6 可用（Surge 手册：低版本设置 mode 为配置错误）"
                                    .into(),
                            );
                        }
                        match self.obfs.to_ascii_lowercase().as_str() {
                            "" | "off" | "none" | "http" => {}
                            "tls" => {
                                return Err(
                                    "snell v4/v5 obfs=tls 官方服务端不支持（仅 http），未实现"
                                        .into(),
                                )
                            }
                            other => {
                                return Err(format!(
                                    "snell obfs={other} 未实现（v4/v5 支持 http）"
                                ))
                            }
                        }
                    }
                    6 => {
                        // v6 已确认：PSK 长度上限、无 obfs、mode 三值；
                        // 外层整形线格式公开资料不足以确认，连接时
                        // 明确报错（snell::connect_*），不冒充兼容。
                        if self.psk.len() > 255 {
                            return Err("snell v6 psk 须为 12-255 字节".into());
                        }
                        if !self.obfs.is_empty()
                            && !matches!(
                                self.obfs.to_ascii_lowercase().as_str(),
                                "off" | "none"
                            )
                        {
                            return Err("snell v6 不支持 obfs（整形由 PSK 派生）".into());
                        }
                        match self.mode.to_ascii_lowercase().as_str() {
                            "" | "default" | "unshaped" | "unsafe-raw" => {}
                            other => {
                                return Err(format!(
                                    "snell v6 mode={other} 未知（default/unshaped/unsafe-raw）"
                                ))
                            }
                        }
                    }
                    0 => {
                        return Err(
                            "snell 节点缺少 version（Surge 缺省 v1，本实现仅 v4/v5 可连接、v6 实验性报错，请显式声明 version=5）"
                                .into(),
                        )
                    }
                    other => {
                        return Err(format!(
                            "snell version={other} 未实现（v1-v3 旧线格式未实现，支持 version=4/5，v6 实验性）"
                        ))
                    }
                }
            }
            ProtocolKind::Wireguard => {
                crate::wireguard::validate_config(self)?;
            }
            ProtocolKind::Tailscale => {
                crate::tailscale::validate_config(self)?;
            }
            ProtocolKind::Trusttunnel => {
                crate::trusttunnel::validate_config(self)?;
            }
            ProtocolKind::Masque => {
                crate::masque::validate_config(self)?;
            }
            ProtocolKind::Vless => {
                // 仅 REALITY 安全层走 Rust（普通 TLS/明文 VLESS
                // 由 Swift 实现，不经此配置）。
                if parse_uuid(&self.uuid).is_none() {
                    return Err("vless 节点缺少有效 uuid".into());
                }
                crate::reality::parse_public_key(&self.reality_pbk)
                    .map_err(|e| e.to_string())?;
                crate::reality::parse_short_id(&self.reality_sid)
                    .map_err(|e| e.to_string())?;
                if self.sni.is_empty() {
                    return Err("vless REALITY 节点缺少 sni（借用站点域名）".into());
                }
                match self.reality_fp.to_ascii_lowercase().as_str() {
                    "" | "chrome" | "firefox" | "safari" | "ios"
                    | "android" | "edge" | "360" | "qq" | "random"
                    | "randomized" => {}
                    other => {
                        return Err(format!("vless REALITY fp={other} 未知指纹"))
                    }
                }
                match self.flow.to_ascii_lowercase().as_str() {
                    "" | "xtls-rprx-vision" => {}
                    other => {
                        return Err(format!(
                            "vless flow={other} 未实现（仅 xtls-rprx-vision）"
                        ))
                    }
                }
                if !self.reality_spx.is_empty()
                    && !self.reality_spx.starts_with('/')
                {
                    return Err("vless REALITY spx 应为以 / 开头的路径".into());
                }
                match self.transport.to_ascii_lowercase().as_str() {
                    "" | "tcp" => {}
                    "grpc" | "gun" => {
                        if !self.flow.is_empty() {
                            return Err(
                                "vless REALITY gRPC 组合不支持 Vision flow".into(),
                            );
                        }
                        crate::proto_ext::GrpcMode::parse(&self.grpc_mode)?;
                        crate::proto_ext::grpc_path(
                            &self.grpc_service_name,
                            crate::proto_ext::GrpcMode::Gun,
                        )?;
                    }
                    other => {
                        return Err(format!(
                            "vless REALITY transport={other} 未实现（支持 tcp/grpc）"
                        ))
                    }
                }
            }
            ProtocolKind::Ss => {
                if self.ss_method.is_empty() {
                    return Err("ss 节点缺少 encrypt-method".into());
                }
                if self.password.is_empty() {
                    return Err("ss 节点缺少 password".into());
                }
            }
            ProtocolKind::Trojan => {
                if self.password.is_empty() {
                    return Err("trojan 节点缺少 password".into());
                }
                match self.security.to_ascii_lowercase().as_str() {
                    "" | "none" | "tls" => {}
                    other => return Err(format!("trojan security={other} 未实现")),
                }
                match self.transport.to_ascii_lowercase().as_str() {
                    "" | "tcp" | "ws" | "grpc" | "gun" => {}
                    other => return Err(format!("trojan transport={other} 未实现")),
                }
            }
            ProtocolKind::Vmess => {
                if parse_uuid(&self.uuid).is_none() {
                    return Err("vmess 节点缺少有效 uuid".into());
                }
                match self.security.to_ascii_lowercase().as_str() {
                    "" | "none" | "tls" => {}
                    other => return Err(format!("vmess security={other} 未实现")),
                }
                match self.transport.to_ascii_lowercase().as_str() {
                    "" | "tcp" | "ws" | "grpc" | "gun" => {}
                    other => return Err(format!("vmess transport={other} 未实现")),
                }
            }
            ProtocolKind::Socks5 | ProtocolKind::Http => {}
        }
        if let Some(underlying) = &self.underlying {
            underlying.validate()?;
            match underlying.protocol {
                ProtocolKind::Hysteria2
                | ProtocolKind::Tuic
                | ProtocolKind::Wireguard
                | ProtocolKind::Tailscale => {
                    return Err(
                        "underlying-proxy 前置为 QUIC/WireGuard/Tailscale 协议时链式 TCP 未实现（需 UDP 中继面）；请改用 socks5/http/snell/vless-reality/trusttunnel 前置"
                            .into(),
                    );
                }
                _ => {}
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

    /// 连接用端口：port_range 存在时在范围内随机选（此为
    /// quinn 视角的恒定对端端口，中途跳跃在 UDP 层改写）。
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
