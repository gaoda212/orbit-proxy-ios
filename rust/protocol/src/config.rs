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
    /// 仅作 underlying-proxy 前置：直连类内置策略
    /// （CELLULAR/CELLULAR-ONLY/HYBRID/NO-HYBRID/
    /// DIRECT），以 bind_ip 源地址绑定近似接口选择。
    Direct,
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
    /// TLS SNI；空则用 host；"off" = 不发送 SNI 扩展，
    /// 证书仍按 cert_verify_name（未设则 host）校验
    /// （Surge sni=off 语义，见 tls_connect_name）。
    #[serde(default)]
    pub sni: String,
    /// 预期证书名（Surge server-cert-verify-name）；空 =
    /// 按 SNI（sni=off 时按 host）校验。非空时证书链
    /// 名称校验改用此名，SNI 仍按 sni 字段发送。
    #[serde(default)]
    pub cert_verify_name: String,
    /// TLS 客户端指纹（Surge client-fingerprint）：
    /// ""/"auto"（缺省，当前 = Apple）/"apple-26"/
    /// "chromium-155"/"none"。仅 TCP 类 TLS 代理生效；
    /// QUIC 协议自建 ClientHello、忽略此项。Rust 路径
    /// 以 rustls provider 塑形（套件/组/sigalgs 顺序与
    /// Ed25519 声明），扩展集与顺序无法与 Apple/
    /// BoringSSL 逐字节一致，不冒充 uTLS；Swift 系统
    /// TLS 路径才是真 Apple 指纹（见 tls_client.rs）。
    #[serde(default)]
    pub client_fingerprint: String,
    #[serde(default)]
    pub skip_cert_verify: bool,
    /// Hysteria2 pinSHA256：叶子证书 SHA-256（hex，可带冒号）。
    #[serde(default)]
    pub pin_sha256: String,
    #[serde(default)]
    pub alpn: Vec<String>,
    /// Hysteria2 obfs 类型："" / "salamander" / "gecko"
    /// （Surge gecko-password/salamander-password 由
    /// Swift 归一到此二字段）；其余明确报错。
    #[serde(default)]
    pub obfs: String,
    #[serde(default)]
    pub obfs_password: String,
    /// Gecko 分片包长下限/上限（官方 minPacketSize/
    /// maxPacketSize，缺省 512/1200，上限 ≤2048）；
    /// 0 = 缺省。仅 obfs=gecko 可设。
    #[serde(default)]
    pub gecko_min_packet_size: u32,
    #[serde(default)]
    pub gecko_max_packet_size: u32,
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
    /// TUIC reduce-rtt / ShadowQUIC 0-RTT early data。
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
    /// Snell version：4/5 同线格式；6 为 PSK 派生 profile
    /// 整形（已与官方 snell-server v6.0.0 实测互通，
    /// 见 snell.rs 文件头与 docs/snell-v6.md）。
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
    /// Snell userkey（多用户服务端用户密钥，mihomo/sing-box/
    /// Stash 同名字段；Surge 手册无此参数）：作请求头
    /// ClientID 原样发送（UTF-8，≤255B，空=不发送，
    /// clientID_len=0）。psk 仍是传输共享密钥，两者独立。
    #[serde(default)]
    pub userkey: String,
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
    /// accept-incoming：peer 入站 TCP（目的非本机）
    /// 交 Swift 按 [Rule] 处理（Event::Inbound），
    /// 与 allow-peer-access（转本机服务）独立。
    #[serde(default)]
    pub wg_accept_incoming: bool,
    /// 出口接口源地址绑定（CELLULAR 等上一跳/节点
    /// interface=cellular 由 Swift 解析接口地址填入）；
    /// 空=不绑定。bind_fallback=true 为偏好语义
    /// （CELLULAR：绑定失败/建连失败回退默认路由），
    /// false 为必需语义（CELLULAR-ONLY：失败即报错）。
    #[serde(default)]
    pub bind_ip: String,
    #[serde(default)]
    pub bind_fallback: bool,
    /// 必需接口（CELLULAR-ONLY/interface 无
    /// allow-other-interface）：bind_ip 为空（接口
    /// 不可用）时报错，不静默默认路由直连。
    #[serde(default)]
    pub bind_required: bool,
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
    /// MASQUE 模式：""=通用 CONNECT/CONNECT-UDP，
    /// "warp"=Cloudflare WARP cf-connect-ip（配置文本
    /// mode=warp，见 warp.rs）。WARP 复用字段：host=
    /// endpoint IP、port（0=443）、private_key=设备
    /// ECDSA P-256 私钥 base64（SEC1/PKCS8 DER 或 PEM）、
    /// self_ip/self_ip_v6=分配地址、sni（空=
    /// consumer-masque.cloudflareclient.com）、mtu
    /// （0=1280）。
    #[serde(default)]
    pub masque_mode: String,
    /// WARP endpoint 公钥：base64 的 SPKI DER，服务端
    /// 叶子证书 SPKI 与此 pin 比对（不走 WebPKI 链；
    /// 配置文本 endpoint-public-key）。
    #[serde(default)]
    pub endpoint_pub_key: String,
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
    /// 接受 tailnet DNS（官方 --accept-dns，默认开）：
    /// 关时不用 MagicDNS 与控制面下发的 resolver，
    /// 仅显式 dns_servers 生效。
    #[serde(default = "default_true")]
    pub accept_dns: bool,
    /// 状态上报作用域标识（Swift 身份存储键）：引擎经
    /// Event::Notice 回报等待授权/已加入状态时原样带回，
    /// App 据此归属到对应节点。不含任何密钥。
    #[serde(default)]
    pub status_scope: String,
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
    /// peer-passthrough-ports：allow-peer-access
    /// 开放的本机 TCP/UDP 端口列表；空=默认常用集。
    #[serde(default)]
    pub peer_ports: Vec<u16>,
    /// accept-incoming：peer 入站 TCP（目的非本机）
    /// 交 Swift 按 [Rule] 处理，与 allow-peer-access
    /// 独立（见 wg_accept_incoming）。
    #[serde(default)]
    pub accept_incoming: bool,
    /// 空闲超时秒（idle-timeout，旧名 idle-keepalive 由
    /// Swift 侧兼容映射）：引擎无活动超过该时长自动停机
    /// 回收，下次连接重建；0=不回收（常驻）。
    #[serde(default)]
    pub ts_idle_timeout: u64,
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
    /// edge/360/qq/random/randomized）；空时按
    /// client_fingerprint 映射（auto/apple-26/none →
    /// safari，chromium-155 → chrome；Surge 语义）。
    #[serde(default)]
    pub reality_fp: String,
    /// REALITY ML-DSA-65 校验公钥（Surge
    /// reality-mldsa65-verify / 分享链接 pqv，base64
    /// 或 base64url，解码须为 1952 字节）。非空时服务端
    /// 临时证书首个扩展须携带 ML-DSA-65 签名并验通，
    /// 缺失/不符一律握手失败（fail-closed）；空 = 不校验
    /// （与未启用 mldsa65Seed 的服务端兼容）。
    #[serde(default)]
    pub reality_mldsa65_verify: String,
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
    /// Trojan/VMess/VLESS security：""/none/tls。
    #[serde(default)]
    pub security: String,
    /// https / socks5-tls 主节点（或前置）的 TLS 层开关；
    /// 指纹/ALPN/SNI 语义与 TCP 类 TLS 一致。
    #[serde(default)]
    pub tls: bool,
    /// VMess 加密：aes-128-gcm/chacha20-poly1305/none。
    #[serde(default)]
    pub vmess_security: String,
    #[serde(default)]
    pub alter_id: u32,
    // MARK: AnyTLS / h2-connect / Naive / SSH / SSR / ShadowQUIC
    // （extra.rs / ssh.rs；Swift 实现保留作未编入 Rust 时回退）
    /// SSR protocol（origin/auth_sha1_v4/auth_aes128_*/
    /// auth_chain_a..f）；未实现值明确报错，不静默按 SS 处理。
    #[serde(default)]
    pub ssr_protocol: String,
    /// SSR obfs（plain/http_simple/http_post/random_head/
    /// tls1.2_ticket_auth/fastauth）；未实现值明确报错。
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
    /// ShadowQUIC UDP 模式：false=QUIC datagram（命令
    /// 0x03，默认），true=单向流（命令 0x04，官方
    /// over-stream）。username/password 复用上方字段
    /// （JLS user_iv/user_pwd），sni 为伪装域名。
    #[serde(default)]
    pub udp_over_stream: bool,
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

    /// MASQUE WARP 模式（mode=warp，cf-connect-ip）。
    pub fn is_warp(&self) -> bool {
        self.protocol == ProtocolKind::Masque
            && self.masque_mode.trim().eq_ignore_ascii_case("warp")
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_depth(0)
    }

    /// underlying 嵌套深度上限 4（与 Swift configDict /
    /// chain::MAX_DEPTH 同口径）：配置是树形结构无环，
    /// 但深嵌套 JSON 的递归校验/拨号可撑爆栈，配置面
    /// 直接拒绝，不等建连时才失败。
    fn validate_depth(&self, depth: usize) -> Result<(), String> {
        if depth > 4 {
            return Err(
                "underlying-proxy 链过深/成环（深度上限 4）".into(),
            );
        }
        if !self.masque_mode.trim().is_empty()
            && self.protocol != ProtocolKind::Masque
        {
            return Err(
                "mode=warp 仅 masque 节点可用（其他协议请去掉 mode 参数）"
                    .into(),
            );
        }
        if self.protocol == ProtocolKind::Masque
            && !matches!(
                self.masque_mode.trim().to_ascii_lowercase().as_str(),
                "" | "warp"
            )
        {
            return Err(format!(
                "masque mode={} 未知（留空=通用 CONNECT/CONNECT-UDP，warp=Cloudflare WARP）",
                self.masque_mode.trim()
            ));
        }
        if !matches!(
            self.protocol,
            ProtocolKind::Wireguard | ProtocolKind::Tailscale
        ) {
            if self.host.is_empty() {
                return Err("节点缺少 host".into());
            }
            // WARP port 缺省 443（warp::effective_port）。
            if self.port == 0
                && self.port_range.is_none()
                && !self.is_warp()
            {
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
        self.validate_common_tls()?;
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
                // Gecko 包长界（官方：min 缺省 512、max 缺省
                // 1200、max ≤2048 且 max ≥ min）。
                if self.gecko_min_packet_size != 0
                    || self.gecko_max_packet_size != 0
                {
                    if !self.obfs.eq_ignore_ascii_case("gecko") {
                        return Err(
                            "gecko-min/max-packet-size 仅 obfs=gecko 可设"
                                .into(),
                        );
                    }
                    let min = self.gecko_min_effective();
                    let max = self.gecko_max_effective();
                    if min < 64 || max > 2048 || max < min {
                        return Err(format!(
                            "gecko 包长界无效：min={min} max={max}（须 64≤min≤max≤2048）"
                        ));
                    }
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
                // userkey 作 ClientID 发送，长度字段 1B：
                // 超 255B 明确报错，不截断（截断会静默变成
                // 另一个用户）。v4/v5/v6 请求头均有 ClientID
                // 字段（sing-box v5 多用户亦用），不按版本拒绝；
                // mihomo 限 v6 是其配置策略，非线格式限制。
                if self.userkey.len() > 255 {
                    return Err(format!(
                        "snell userkey 须为至多 255 字节（实际 {} 字节）",
                        self.userkey.len()
                    ));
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
                        // v6：PSK 长度、无 obfs、mode 三值在此
                        // 校验（已与官方 snell-server v6.0.0
                        // 实测互通，见 docs/snell-v6.md）。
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
                            "snell 节点缺少 version（Surge 缺省 v1，本实现支持 version=4/5/6，请显式声明）"
                                .into(),
                        )
                    }
                    other => {
                        return Err(format!(
                            "snell version={other} 未实现（v1-v3 旧线格式未实现，支持 version=4/5/6）"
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
                if parse_uuid(&self.uuid).is_none() {
                    return Err("vless 节点缺少有效 uuid".into());
                }
                if self.reality_pbk.trim().is_empty() {
                    // 普通 VLESS（明文/TLS/WS/gRPC）：Swift
                    // 路径为 Apple 指纹；Chromium/none 指纹
                    // 经此 Rust 路径塑形。
                    match self.security.to_ascii_lowercase().as_str() {
                        "" | "none" | "tls" => {}
                        other => {
                            return Err(format!(
                                "vless security={other} 未实现（无 pbk 时支持 none/tls，REALITY 需 reality-public-key）"
                            ))
                        }
                    }
                    match self.transport.to_ascii_lowercase().as_str() {
                        "" | "tcp" | "ws" | "websocket" | "grpc"
                        | "gun" => {}
                        other => {
                            return Err(format!(
                                "vless transport={other} 未实现（支持 tcp/ws/grpc）"
                            ))
                        }
                    }
                    if !self.reality_mldsa65_verify.trim().is_empty() {
                        return Err(
                            "reality-mldsa65-verify 需配合 REALITY 公钥"
                                .into(),
                        );
                    }
                    match self.flow.to_ascii_lowercase().as_str() {
                        "" => {}
                        "xtls-rprx-vision"
                        | "xtls-rprx-vision-udp443" => {
                            return Err(
                                "vless Vision flow 在普通 TLS Rust 路径未实现（请用 REALITY 或 Apple 指纹 Swift 路径）"
                                    .into(),
                            );
                        }
                        other => {
                            return Err(format!(
                                "vless flow={other} 未实现"
                            ))
                        }
                    }
                } else {
                crate::reality::parse_public_key(&self.reality_pbk)
                    .map_err(|e| e.to_string())?;
                crate::reality::parse_short_id(&self.reality_sid)
                    .map_err(|e| e.to_string())?;
                if self.sni.is_empty() {
                    return Err("vless REALITY 节点缺少 sni（借用站点域名）".into());
                }
                if self.sni_is_off() {
                    return Err(
                        "vless REALITY 不支持 sni=off（SNI 须为服务端借用站点域名）"
                            .into(),
                    );
                }
                if !self.reality_mldsa65_verify.trim().is_empty() {
                    decode_mldsa65_verify(&self.reality_mldsa65_verify)?;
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
                // auth_aes128_md5 / auth_aes128_sha1 /
                // auth_chain_a..f，obfs plain / http_simple /
                // http_post / random_head /
                // tls1.2_ticket_auth / tls1.2_ticket_fastauth
                // （均可带 _compatible 后缀，客户端行为
                // 相同）。其余明确报错，不静默降级。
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
                        | "auth_chain_a"
                        | "auth_chain_b"
                        | "auth_chain_c"
                        | "auth_chain_d"
                        | "auth_chain_e"
                        | "auth_chain_f"
                );
                let obfs_ok = matches!(
                    obfs_norm.as_str(),
                    "plain"
                        | "http_simple"
                        | "http_post"
                        | "random_head"
                        | "tls1.2_ticket_auth"
                        | "tls1.2_ticket_fastauth"
                );
                if !proto_ok || !obfs_ok {
                    return Err(format!(
                        "SSR protocol={proto} obfs={obfs} 未实现（已实现 protocol origin/auth_sha1_v4/auth_aes128_md5/auth_aes128_sha1/auth_chain_a..f + obfs plain/http_simple/http_post/random_head/tls1.2_ticket_auth/tls1.2_ticket_fastauth；其余未实现，不静默降级）"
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
                // JLS 凭据：username=user_iv、password=user_pwd，
                // 两者必填；SNI 是伪装域名（服务端按此回落
                // 上游），sni=off/IP 字面量无伪装语义，拒绝。
                if self.username.trim().is_empty() {
                    return Err(
                        "shadowquic 节点缺少 username（JLS user_iv）"
                            .into(),
                    );
                }
                if self.password.is_empty() {
                    return Err(
                        "shadowquic 节点缺少 password（JLS user_pwd）"
                            .into(),
                    );
                }
                if self.sni_is_off() {
                    return Err(
                        "shadowquic 不支持 sni=off（SNI 是 JLS 伪装域名，必填）"
                            .into(),
                    );
                }
                let sni = self.tls_connect_name();
                if sni.is_empty()
                    || sni.parse::<std::net::IpAddr>().is_ok()
                {
                    return Err(format!(
                        "shadowquic SNI {sni} 不是伪装域名（须为域名且与服务端 jls-upstream 一致）"
                    ));
                }
                match self.cc.trim().to_ascii_lowercase().as_str() {
                    "" | "cubic" | "bbr" | "reno" | "new_reno" => {}
                    other => {
                        return Err(format!(
                            "shadowquic congestion-control={other} 不支持（cubic/bbr/reno）"
                        ));
                    }
                }
                // zero-rtt：PSK 票据恢复 + 0-RTT early data（shadowquic.rs）。
            }
            ProtocolKind::Socks5 | ProtocolKind::Http => {}
            // 直连类内置策略前置：仅 bind_ip 语义，无协议参数。
            ProtocolKind::Direct => {}
        }
        // QUIC 主节点（hy2/tuic/masque/naive+quic/
        // trusttunnel http3）带 underlying：UDP 数据报
        // 经前置 UDP 中继面（chain::open_udp_relay_socket：
        // socks5/ss/ssr/masque 通用 CONNECT-UDP 与 WARP
        // 内层会话/hy2/tuic/WireGuard/Tailscale）；其他
        // 前置无 UDP 中继面，明确报错，不静默直连/忽略
        // 前置。Direct 为接口绑定直连（CELLULAR 等，
        // Swift 通常已映射 bind_* 不嵌套，此处同样放行）。
        let quic_main = matches!(
            self.protocol,
            ProtocolKind::Hysteria2
                | ProtocolKind::Tuic
                | ProtocolKind::Masque
                | ProtocolKind::Shadowquic
        ) || (self.protocol == ProtocolKind::Naive
            && self.transport.eq_ignore_ascii_case("quic"))
            || (self.protocol == ProtocolKind::Trusttunnel
                && matches!(
                    self.tt_protocol
                        .trim()
                        .to_ascii_lowercase()
                        .as_str(),
                    "http3" | "h3"
                ));
        if quic_main {
            if let Some(underlying) = &self.underlying {
                if !matches!(
                    underlying.protocol,
                    ProtocolKind::Socks5
                        | ProtocolKind::Ss
                        | ProtocolKind::Ssr
                        | ProtocolKind::Direct
                        | ProtocolKind::Masque
                        | ProtocolKind::Hysteria2
                        | ProtocolKind::Tuic
                        | ProtocolKind::Wireguard
                        | ProtocolKind::Tailscale
                ) {
                    return Err(format!(
                        "QUIC 主节点 underlying-proxy 前置 {:?} 的 UDP 中继未实现（已实现 socks5/ss/ssr/masque 通用与 WARP/hy2/tuic/WireGuard/Tailscale 前置），不静默直连",
                        underlying.protocol
                    ));
                }
            }
        }
        // Tailscale 主节点 underlying 无中继面（控制面/
        // DERP 直连）：与 Swift 同口径明确拒绝，不静默
        // 忽略前置直连。CELLULAR 等内置上一跳由 Swift
        // 映射 bind_*，不以嵌套 underlying 下发。
        if self.protocol == ProtocolKind::Tailscale
            && self.underlying.is_some()
        {
            return Err(
                "tailscale 节点 underlying-proxy 链式未实现（控制面/DERP 只能直连；CELLULAR/CELLULAR-ONLY 上一跳可用）"
                    .into(),
            );
        }
        if let Some(underlying) = &self.underlying {
            underlying.validate_depth(depth + 1)?;
            // hy2/tuic/WireGuard/Tailscale/通用 masque
            // 作前置已接（TCP 链式 + UDP 中继，见
            // chain.rs/front.rs）；shadowquic 前置未接
            // （JLS 会话无前置面），明确拒绝不静默直连。
            if underlying.protocol == ProtocolKind::Shadowquic {
                return Err(
                    "underlying-proxy 前置为 shadowquic 时链式未实现；请改用 socks5/http/snell/vless-reality/trusttunnel/masque/hy2/tuic/WireGuard/Tailscale 前置"
                        .into(),
                );
            }
            // WireGuard 前置 listen-port 服务端模式无
            // 主动握手面，配置面明确拒绝（主节点服务端
            // 模式不受影响，见 front::engine_front）。
            if underlying.protocol == ProtocolKind::Wireguard
                && underlying.wg_listen_port != 0
            {
                return Err(
                    "underlying-proxy 前置 WireGuard 为 listen-port 服务端模式，不能作前置（请去掉 listen-port 或改用客户端节点）"
                        .into(),
                );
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

    /// sni=off：不发送 SNI 扩展（Surge 保留值，大小写不敏感）。
    pub fn sni_is_off(&self) -> bool {
        self.sni.trim().eq_ignore_ascii_case("off")
    }

    /// 实际发送的 SNI；None = 不发送（sni=off）。
    pub fn sni_name(&self) -> Option<&str> {
        if self.sni_is_off() {
            None
        } else if self.sni.trim().is_empty() {
            Some(&self.host)
        } else {
            Some(self.sni.trim())
        }
    }

    /// 传给 rustls/quinn 的 ServerName：决定 SNI 扩展内容
    /// （配合 enable_sni=false 时仅作校验名）。sni=off 时
    /// 用预期证书名（未设则服务器地址 host）校验、不发
    /// SNI；自定义 sni 时发该 SNI，verify-name 由自定义
    /// verifier 另行校验（见 tls_client）。
    pub fn tls_connect_name(&self) -> &str {
        if self.sni_is_off() {
            if self.cert_verify_name.trim().is_empty() {
                &self.host
            } else {
                self.cert_verify_name.trim()
            }
        } else if self.sni.trim().is_empty() {
            &self.host
        } else {
            self.sni.trim()
        }
    }

    /// HTTP Host 头 / gRPC authority 缺省名：自定义 SNI
    /// （非 off）优先，否则服务器地址；绝不把 "off"
    /// 当主机名发出。
    pub fn host_header_name(&self) -> &str {
        match self.sni_name() {
            Some(name) if !self.sni.trim().is_empty() => name,
            _ => &self.host,
        }
    }

    /// 兼容旧调用：等价 tls_connect_name（sni=off 时不再
    /// 返回字面 "off"）。
    pub fn server_name(&self) -> &str {
        self.tls_connect_name()
    }

    /// 生效的客户端指纹：未设/auto/apple-26 → Apple
    /// （Surge 缺省 auto 当前为 Apple 26）。
    pub fn effective_client_fingerprint(&self) -> ClientFingerprint {
        match self.client_fingerprint.trim().to_ascii_lowercase().as_str() {
            "chromium-155" => ClientFingerprint::Chromium,
            "none" => ClientFingerprint::None,
            _ => ClientFingerprint::Apple,
        }
    }

    /// REALITY ClientHello 指纹名：显式 fp 优先；空时按
    /// client-fingerprint 映射（Surge：auto=Apple，
    /// none 在 REALITY 下按 auto，chromium-155=Chrome）。
    pub fn reality_fp_effective(&self) -> String {
        let fp = self.reality_fp.trim().to_ascii_lowercase();
        if !fp.is_empty() {
            return fp;
        }
        match self.effective_client_fingerprint() {
            ClientFingerprint::Chromium => "chrome".into(),
            _ => "safari".into(),
        }
    }

    pub fn gecko_min_effective(&self) -> u32 {
        if self.gecko_min_packet_size == 0 {
            512
        } else {
            self.gecko_min_packet_size
        }
    }

    pub fn gecko_max_effective(&self) -> u32 {
        if self.gecko_max_packet_size == 0 {
            1200
        } else {
            self.gecko_max_packet_size
        }
    }

    /// QUIC ALPN：显式 alpn 优先，缺省 h3。TCP 路径的
    /// 缺省由 tls_client::default_alpn 按指纹/协议决定。
    pub fn alpn_list(&self) -> Vec<Vec<u8>> {
        if self.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            self.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
        }
    }

    /// 全协议通用 TLS 参数校验：指纹取值、ALPN 形态、
    /// SNI/预期证书名形态、pin 形态、ECH 与 sni=off
    /// 冲突、ML-DSA 公钥归属、MASQUE 端口跳跃。
    fn validate_common_tls(&self) -> Result<(), String> {
        match self
            .client_fingerprint
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "auto" | "apple-26" | "chromium-155" | "none" => {}
            other => {
                return Err(format!(
                    "client-fingerprint={other} 未知（支持 auto/apple-26/chromium-155/none）"
                ))
            }
        }
        for token in &self.alpn {
            if token.is_empty()
                || token.len() > 255
                || token
                    .chars()
                    .any(|c| c.is_control() || c == ' ' || c == ',')
            {
                return Err(format!("alpn 项无效：{token:?}"));
            }
        }
        let sni = self.sni.trim();
        if !sni.is_empty() && !self.sni_is_off() && !valid_tls_name(sni) {
            return Err(format!(
                "sni={sni} 不是有效主机名/IP（不发送 SNI 请写 sni=off）"
            ));
        }
        let verify = self.cert_verify_name.trim();
        if !verify.is_empty() {
            if verify.eq_ignore_ascii_case("off") || !valid_tls_name(verify)
            {
                return Err(format!(
                    "server-cert-verify-name={verify} 不是有效主机名/IP"
                ));
            }
        }
        if !self.pin_sha256.is_empty()
            && parse_pin_sha256(&self.pin_sha256).is_none()
        {
            return Err(
                "server-cert-fingerprint-sha256 应为 32 字节证书哈希的 hex"
                    .into(),
            );
        }
        if self.sni_is_off()
            && (self.ech || !self.ech_config_list.trim().is_empty())
        {
            return Err(
                "sni=off 与 ECH 不能组合（ECH 需外层 SNI 选站），请二选一"
                    .into(),
            );
        }
        if !self.reality_mldsa65_verify.trim().is_empty()
            && self.protocol != ProtocolKind::Vless
        {
            return Err(
                "reality-mldsa65-verify 仅 VLESS REALITY 节点可用".into(),
            );
        }
        // MASQUE 端口跳跃：去重/零端口/间隔上限（Swift 侧
        // 已展开范围，此处防 JSON 直传绕过）。
        if !self.port_hopping.is_empty() {
            let mut seen = std::collections::HashSet::new();
            for port in &self.port_hopping {
                if *port == 0 {
                    return Err("port-hopping 含 0 端口".into());
                }
                if !seen.insert(*port) {
                    return Err(format!("port-hopping 端口重复：{port}"));
                }
            }
            if self.port_hopping_interval > 7 * 24 * 3600 {
                return Err("port-hopping-interval 过大（上限 7 天）".into());
            }
        }
        Ok(())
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

/// 生效的 TLS 客户端指纹（Surge client-fingerprint）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ClientFingerprint {
    #[default]
    Apple,
    Chromium,
    None,
}

/// TLS 名称形态：DNS 主机名或 IP 字面量。拒绝 URL/端口/
/// 控制符/空格形态，避免把 "host:port"、"https://…"
/// 之类误填值当 SNI/校验名发出。
pub fn valid_tls_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    if name.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if name.starts_with('.') || name.ends_with('.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

/// ML-DSA-65 公钥长度（FIPS 204）。
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
/// ML-DSA-65 签名长度（FIPS 204）。
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// 解码 reality-mldsa65-verify：base64/base64url、填充
/// 可有可无（Surge 手册口径），解码须恰为 1952 字节。
pub fn decode_mldsa65_verify(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '=')))
    {
        return Err("reality-mldsa65-verify 含非 base64 字符".into());
    }
    let bytes = crate::reality::base64url_decode(trimmed)
        .ok_or("reality-mldsa65-verify 不是有效 base64")?;
    if bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
        return Err(format!(
            "reality-mldsa65-verify 应为 ML-DSA-65 公钥 {MLDSA65_PUBLIC_KEY_LEN} 字节，实际 {} 字节",
            bytes.len()
        ));
    }
    Ok(bytes)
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

#[cfg(test)]
mod task_b_tests {
    use super::*;

    fn base(protocol: ProtocolKind) -> NodeConfig {
        NodeConfig {
            protocol,
            host: "203.0.113.7".into(),
            port: 443,
            password: "secret".into(),
            ..Default::default()
        }
    }

    #[test]
    fn sni_off_and_verify_name_resolution() {
        let mut cfg = base(ProtocolKind::Masque);
        cfg.sni = "off".into();
        assert!(cfg.sni_is_off());
        assert_eq!(cfg.sni_name(), None);
        // 不发 SNI，按服务器地址校验。
        assert_eq!(cfg.tls_connect_name(), "203.0.113.7");
        assert_eq!(cfg.host_header_name(), "203.0.113.7");
        cfg.cert_verify_name = "expected.example".into();
        assert_eq!(cfg.tls_connect_name(), "expected.example");
        cfg.validate().unwrap();
        // 自定义 SNI + 不同预期证书名：SNI 照发自定义值。
        cfg.sni = "front.example".into();
        assert_eq!(cfg.sni_name(), Some("front.example"));
        assert_eq!(cfg.tls_connect_name(), "front.example");
        assert_eq!(cfg.host_header_name(), "front.example");
        cfg.validate().unwrap();
        // 非法形态拒绝。
        cfg.sni = "https://front.example".into();
        assert!(cfg.validate().is_err());
        cfg.sni = "front.example".into();
        cfg.cert_verify_name = "off".into();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn fingerprint_and_alpn_validation() {
        let mut cfg = base(ProtocolKind::Trojan);
        assert_eq!(
            cfg.effective_client_fingerprint(),
            ClientFingerprint::Apple
        );
        cfg.client_fingerprint = "chromium-155".into();
        assert_eq!(
            cfg.effective_client_fingerprint(),
            ClientFingerprint::Chromium
        );
        cfg.client_fingerprint = "chrome".into();
        assert!(cfg.validate().is_err());
        cfg.client_fingerprint = "none".into();
        cfg.alpn = vec!["h2".into(), "bad token".into()];
        assert!(cfg.validate().is_err());
        cfg.alpn = vec!["h2".into()];
        cfg.validate().unwrap();
    }

    #[test]
    fn masque_port_hopping_and_username_validation() {
        let mut cfg = base(ProtocolKind::Masque);
        cfg.username = "user".into();
        cfg.port_hopping = vec![5000, 5001, 6000];
        cfg.port_hopping_interval = 30;
        cfg.validate().unwrap();
        cfg.port_hopping = vec![5000, 5000];
        assert!(cfg.validate().is_err());
        cfg.port_hopping = vec![0];
        assert!(cfg.validate().is_err());
        cfg.port_hopping = vec![5000];
        cfg.username = "user:name".into();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn reality_mldsa_and_sni_off_validation() {
        let mut cfg = base(ProtocolKind::Vless);
        cfg.uuid = "123e4567-e89b-12d3-a456-426614174000".into();
        // pbk: 32 字节全零的 base64url。
        cfg.reality_pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
        cfg.sni = "www.example.com".into();
        cfg.validate().unwrap();
        cfg.sni = "off".into();
        assert!(cfg.validate().is_err());
        cfg.sni = "www.example.com".into();
        cfg.reality_mldsa65_verify = "AAAA".into();
        assert!(cfg.validate().is_err());
        // 1952 字节全零 base64（带填充）。
        cfg.reality_mldsa65_verify =
            crate::snell::base64_encode(&vec![0u8; 1952]);
        cfg.validate().unwrap();
        // 非 VLESS 携带 ML-DSA 公钥拒绝。
        let mut other = base(ProtocolKind::Trojan);
        other.reality_mldsa65_verify =
            crate::snell::base64_encode(&vec![0u8; 1952]);
        assert!(other.validate().is_err());
    }

    #[test]
    fn reality_fp_mapping_from_client_fingerprint() {
        let mut cfg = base(ProtocolKind::Vless);
        assert_eq!(cfg.reality_fp_effective(), "safari");
        cfg.client_fingerprint = "none".into();
        assert_eq!(cfg.reality_fp_effective(), "safari");
        cfg.client_fingerprint = "chromium-155".into();
        assert_eq!(cfg.reality_fp_effective(), "chrome");
        cfg.reality_fp = "firefox".into();
        assert_eq!(cfg.reality_fp_effective(), "firefox");
    }

    #[test]
    fn gecko_packet_size_validation() {
        let mut cfg = base(ProtocolKind::Hysteria2);
        cfg.obfs = "gecko".into();
        cfg.obfs_password = "gecko-pass".into();
        cfg.validate().unwrap();
        assert_eq!(cfg.gecko_min_effective(), 512);
        assert_eq!(cfg.gecko_max_effective(), 1200);
        cfg.gecko_max_packet_size = 4096;
        assert!(cfg.validate().is_err());
        cfg.gecko_max_packet_size = 1000;
        cfg.gecko_min_packet_size = 1500;
        assert!(cfg.validate().is_err());
        cfg.gecko_min_packet_size = 512;
        cfg.validate().unwrap();
        cfg.obfs = "salamander".into();
        assert!(cfg.validate().is_err());
    }
}
