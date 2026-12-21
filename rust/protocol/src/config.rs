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
    Anytls,
    H2connect,
    Naive,
    Ssh,
    Ssr,
    Shadowquic,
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
    /// Snell version：4/5 同线格式；6 为实验性（default
    /// 外层整形无公开可复现规范，以 v5 整形帧尽力兼容、
    /// 未与真实 v6 服务端实测，见 snell.rs 文件头）。
    /// 缺省 0 视为未声明。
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
    /// tfo：TCP Fast Open（拨号 socket 尝试开启，失败回退普通连接）。
    #[serde(default)]
    pub tfo: bool,
    /// ip-version：prefer-ipv4/prefer-ipv6/v4-only/v6-only。
    #[serde(default)]
    pub ip_version: String,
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
    /// Ponte DEVICE:<name> 每连接强制 peer 选择器（短名/
    /// 全名/IP/StableID）；空=普通 tailscale 连接。引擎
    /// 缓存键剔除此字段，同身份复用单引擎（见
    /// quic_client::ts_engine_key）。
    #[serde(default)]
    pub ponte_device: String,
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
    /// VLESS flow："" / "xtls-rprx-vision" /
    /// "xtls-rprx-vision-udp443"（线格式同 vision，仅
    /// 本地放行 UDP/443，见 reality_tls::normalize_flow）。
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
    // MARK: AnyTLS / h2-connect / Naive / SSH / SSR / ShadowQUIC
    // （extra.rs / ssh.rs；Swift 实现保留作未编入 Rust 时回退）
    /// SSR protocol（origin/auth_aes128_*/auth_chain_* 等）；
    /// 非 origin 明确报错，不静默按 SS 处理。
    #[serde(default)]
    pub ssr_protocol: String,
    /// SSR obfs（plain/http_simple/tls1.2_ticket_auth 等）；
    /// 非 plain 明确报错。
    #[serde(default)]
    pub ssr_obfs: String,
    #[serde(default)]
    pub ssr_protocol_param: String,
    #[serde(default)]
    pub ssr_obfs_param: String,
    /// AnyTLS 空闲会话回收秒（0=默认 60）。
    #[serde(default)]
    pub anytls_idle_timeout: u64,
    /// Naive padding 开关（默认开；关时不发 padding 头，
    /// 按普通 HTTP CONNECT 互通）。
    #[serde(default = "default_true")]
    pub naive_padding: bool,
    /// SSH 私钥文本（OpenSSH 格式未加密，Keystore 解出后传入）。
    #[serde(default)]
    pub ssh_private_key: String,
    /// SSH 主机指纹（SHA256:base64，可逗号多值）。
    #[serde(default)]
    pub ssh_fingerprint: String,
    /// SSH 主机公钥 blob（base64，host-key 参数）。
    #[serde(default)]
    pub ssh_host_key: String,
    /// SSH 空闲 keepalive 间隔秒（0=默认 180，负数由 Swift 拦截）。
    #[serde(default)]
    pub ssh_idle_timeout: u64,
    /// underlying-proxy 前置节点（嵌套配置，深度上限 4，
    /// 见 chain.rs）。TCP 类 Rust 协议经前置建连。
    #[serde(default)]
    pub underlying: Option<Box<NodeConfig>>,
    // MARK: shadow-tls（Surge shadow-tls-* 参数，传输层
    // 包装：chain::dial_tcp 建连到节点服务器后先做
    // shadow-tls 握手，内层协议在包装流上运行）
    /// shadow-tls-password；空 = 未启用。
    #[serde(default)]
    pub shadow_tls_password: String,
    /// shadow-tls-sni：握手 SNI（v3 必填；v2 空 = 不发 SNI）。
    #[serde(default)]
    pub shadow_tls_sni: String,
    /// shadow-tls-version：0 = 未声明（Surge 缺省 2）、2、3。
    #[serde(default)]
    pub shadow_tls_version: u32,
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
        self.validate_shadow_tls()?;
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
                // obfs-host/obfs-uri 直接拼进 HTTP 请求头，
                // CR/LF/控制符/空格会造成头注入，配置面拒绝
                // （snell::obfs_http_header 另有同口径防御）。
                for (name, value) in [
                    ("obfs-host", &self.obfs_host),
                    ("obfs-uri", &self.obfs_uri),
                ] {
                    if value
                        .chars()
                        .any(|c| c.is_control() || c == ' ')
                    {
                        return Err(format!(
                            "snell {name} 含 CR/LF/控制符/空格，拒绝拼入 obfs HTTP 头"
                        ));
                    }
                }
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
                        // v6 实验性：PSK 长度、无 obfs、mode 三值
                        // 在此校验；default 外层整形无公开可复现
                        // 规范，连接以 v5 整形帧尽力兼容、未与
                        // 真实 v6 服务端实测（见 snell.rs）。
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
                            "snell 节点缺少 version（Surge 缺省 v1，本实现 v4/v5 可连接、v6 实验性尽力兼容未实测，请显式声明 version=5）"
                                .into(),
                        )
                    }
                    other => {
                        return Err(format!(
                            "snell version={other} 未实现（v1-v3 旧线格式未实现，支持 version=4/5，v6 实验性尽力兼容未实测）"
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
                    // -udp443 为 Xray 本地策略变体：线格式
                    // addon 仍为 xtls-rprx-vision，仅放行
                    // UDP/443（reality_tls::check_udp_flow）。
                    "" | "xtls-rprx-vision"
                    | "xtls-rprx-vision-udp443" => {}
                    other => {
                        return Err(format!(
                            "vless flow={other} 未实现（仅 xtls-rprx-vision / xtls-rprx-vision-udp443）"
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
            ProtocolKind::Anytls => {
                if self.password.is_empty() {
                    return Err("anytls 节点缺少 password".into());
                }
            }
            ProtocolKind::H2connect => {}
            ProtocolKind::Naive => {
                match self.transport.to_ascii_lowercase().as_str() {
                    "" | "https" | "tcp" | "quic" => {}
                    other => {
                        return Err(format!(
                            "naive transport={other} 未实现（支持 https/quic）"
                        ))
                    }
                }
            }
            ProtocolKind::Ssh => {
                if self.username.is_empty() {
                    return Err("ssh 节点缺少 username".into());
                }
                if self.password.is_empty()
                    && self.ssh_private_key.is_empty()
                {
                    return Err(
                        "ssh 节点缺少 password/private-key".into(),
                    );
                }
            }
            ProtocolKind::Ssr => {
                if self.ss_method.is_empty() {
                    return Err("ssr 节点缺少 encrypt-method".into());
                }
                if self.password.is_empty() {
                    return Err("ssr 节点缺少 password".into());
                }
                let proto = if self.ssr_protocol.is_empty() {
                    "origin"
                } else {
                    self.ssr_protocol.as_str()
                };
                let obfs = if self.ssr_obfs.is_empty() {
                    "plain"
                } else {
                    self.ssr_obfs.as_str()
                };
                // 已实现：protocol origin / auth_sha1_v4 /
                // auth_aes128_md5 / auth_aes128_sha1，obfs
                // plain / http_simple / http_post（均可带
                // _compatible 后缀，客户端行为相同）。其余
                // （auth_chain_*、tls1.2_ticket_auth、
                // random_head 等）明确报错，不静默降级。
                let proto_norm = proto
                    .to_ascii_lowercase()
                    .trim_end_matches("_compatible")
                    .to_string();
                let obfs_norm = obfs
                    .to_ascii_lowercase()
                    .trim_end_matches("_compatible")
                    .to_string();
                let proto_ok = matches!(
                    proto_norm.as_str(),
                    "origin"
                        | "auth_sha1_v4"
                        | "auth_aes128_md5"
                        | "auth_aes128_sha1"
                );
                let obfs_ok = matches!(
                    obfs_norm.as_str(),
                    "plain" | "http_simple" | "http_post"
                );
                if !proto_ok || !obfs_ok {
                    return Err(format!(
                        "SSR protocol={proto} obfs={obfs} 未实现（已实现 protocol origin/auth_sha1_v4/auth_aes128_md5/auth_aes128_sha1 + obfs plain/http_simple/http_post；auth_chain_*/tls1.2_ticket_auth/random_head 等未实现，不静默降级）"
                    ));
                }
                // 非法组合：SSR 线格式无 SS2022 头（2022 方法
                // 一律拒绝，哪怕 origin/plain 也不冒充普通
                // SS2022）；auth_* protocol 插件按流式明文
                // 分段设计，与 AEAD 分块不组合（互通实现均
                // 要求旧流加密），配置面明确拒绝。
                let method_norm =
                    self.ss_method.trim().to_ascii_lowercase();
                if method_norm.starts_with("2022-") {
                    return Err(format!(
                        "SSR 不支持 SS2022 方法 {}（SSR 线格式无 2022 头），请改用旧流加密/AEAD 方法或普通 ss 节点",
                        self.ss_method.trim()
                    ));
                }
                let is_aead = matches!(
                    method_norm.as_str(),
                    "aes-128-gcm"
                        | "aes-192-gcm"
                        | "aes-256-gcm"
                        | "chacha20-ietf-poly1305"
                        | "chacha20-poly1305"
                        | "xchacha20-ietf-poly1305"
                );
                if proto_norm != "origin" && is_aead {
                    return Err(format!(
                        "SSR protocol={proto} 与 AEAD 方法 {} 为非法组合（auth_* 仅可配旧流加密），不静默降级",
                        self.ss_method.trim()
                    ));
                }
            }
            ProtocolKind::Shadowquic => {
                return Err(
                    "shadowquic 未实现：命令层有公开规范（官方 PROTOCOL.typ），但其明确把认证交给 JLS，而 JLS 算法未规范化、仅存在于 rustls-jls/quinn-jls fork crate；本工程单 TLS/QUIC 栈（rustls+quinn）无法在不引入第二套 fork 栈的前提下实现，不冒充兼容"
                        .into(),
                );
            }
            ProtocolKind::Socks5 | ProtocolKind::Http => {}
        }
        // QUIC 主节点（hy2/tuic/masque/naive+quic）带
        // underlying：UDP 数据报经 socks5/ss/ssr 前置中继
        // （chain::open_udp_relay_socket）；其他前置无 UDP
        // 中继面，明确报错，不静默直连/忽略前置。
        let quic_main = matches!(
            self.protocol,
            ProtocolKind::Hysteria2
                | ProtocolKind::Tuic
                | ProtocolKind::Masque
        ) || (self.protocol == ProtocolKind::Naive
            && self.transport.eq_ignore_ascii_case("quic"));
        if quic_main {
            if let Some(underlying) = &self.underlying {
                if !matches!(
                    underlying.protocol,
                    ProtocolKind::Socks5
                        | ProtocolKind::Ss
                        | ProtocolKind::Ssr
                ) {
                    return Err(format!(
                        "QUIC 主节点 underlying 前置 {:?} 的 UDP 中继未实现（已实现 socks5/ss/ssr 前置），不静默直连",
                        underlying.protocol
                    ));
                }
            }
        }
        if let Some(underlying) = &self.underlying {
            underlying.validate()?;
            match underlying.protocol {
                ProtocolKind::Hysteria2
                | ProtocolKind::Tuic
                | ProtocolKind::Wireguard
                | ProtocolKind::Tailscale => {
                    return Err(
                        "underlying-proxy 前置为 QUIC/WireGuard/Tailscale 协议时链式未实现（其 UDP 会话模型未接中继面）；请改用 socks5/http/snell/vless-reality/trusttunnel 前置（QUIC 主节点可用 socks5/ss/ssr 前置走 UDP 中继）"
                            .into(),
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// 是否启用 shadow-tls 包装。
    pub fn shadow_tls_enabled(&self) -> bool {
        !self.shadow_tls_password.is_empty()
    }

    /// 生效的 shadow-tls 版本（未声明按 Surge 缺省 2）。
    pub fn shadow_tls_version_effective(&self) -> u32 {
        if self.shadow_tls_version == 0 {
            2
        } else {
            self.shadow_tls_version
        }
    }

    fn validate_shadow_tls(&self) -> Result<(), String> {
        if !self.shadow_tls_enabled() {
            if !self.shadow_tls_sni.is_empty()
                || self.shadow_tls_version != 0
            {
                return Err(
                    "shadow-tls-sni/shadow-tls-version 需配合 shadow-tls-password"
                        .into(),
                );
            }
            return Ok(());
        }
        match self.shadow_tls_version {
            0 | 2 | 3 => {}
            other => {
                return Err(format!(
                    "shadow-tls-version={other} 未实现（支持 2/3，缺省 2）"
                ))
            }
        }
        // Surge 手册：shadow-tls 是 TCP 包装，不能与 QUIC/
        // WireGuard/Tailscale 组合，配置出现明确报错。
        match self.protocol {
            ProtocolKind::Hysteria2
            | ProtocolKind::Tuic
            | ProtocolKind::Masque
            | ProtocolKind::Wireguard
            | ProtocolKind::Tailscale => {
                return Err(
                    "shadow-tls 不能与 QUIC/WireGuard/Tailscale 协议组合（TCP 包装层）"
                        .into(),
                );
            }
            ProtocolKind::Trusttunnel
                if matches!(
                    self.tt_protocol.to_ascii_lowercase().as_str(),
                    "http3" | "h3"
                ) =>
            {
                return Err(
                    "shadow-tls 不能与 trusttunnel http3 组合（QUIC），请用 http2"
                        .into(),
                );
            }
            ProtocolKind::Naive
                if self.transport.eq_ignore_ascii_case("quic") =>
            {
                return Err(
                    "shadow-tls 不能与 naive quic 组合（QUIC），请用 https 传输"
                        .into(),
                );
            }
            ProtocolKind::Shadowquic => {
                return Err(
                    "shadow-tls 不能与 shadowquic 组合（QUIC）".into(),
                );
            }
            _ => {}
        }
        let sni = self.shadow_tls_sni.trim();
        if self.shadow_tls_version_effective() == 3 && sni.is_empty() {
            return Err(
                "shadow-tls v3 节点缺少 shadow-tls-sni（Surge 手册必填）"
                    .into(),
            );
        }
        if !sni.is_empty() && !valid_shadow_sni(sni) {
            return Err(format!(
                "shadow-tls-sni={sni} 不是有效主机名（应为借用站点域名，非 IP 字面量）"
            ));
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

/// shadow-tls-sni 形态校验：DNS 主机名（字母/数字/连字符/
/// 点），不接受 IP 字面量（SNI 选站与证书校验都按域名）。
pub fn valid_shadow_sni(sni: &str) -> bool {
    if sni.len() > 253 || sni.starts_with('.') || sni.ends_with('.') {
        return false;
    }
    if sni.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    sni.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}
