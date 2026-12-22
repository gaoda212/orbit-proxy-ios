//! 真实服务端互通测试 harness（手动运行，默认不跑）。
//!
//! 用法（见 docs/interop-testing.md）：
//!   ORBIT_INTEROP=1 cargo run --example interop -- \
//!       <tcp|udp> <cfg-json-file> <target-host> <target-port>
//!
//! cfg-json 为 Swift 侧同款 NodeConfig JSON（protocol 字段区分
//! hysteria2/tuic/snell/wireguard/tailscale/trusttunnel/vless）。
//! 目标应为 echo 服务：TCP 发送 200000 字节确定性图案并校验
//! 回显逐字节一致，随后半关闭并等待 Closed；UDP 依次发送
//! 32/512/1200 字节数据报并校验回显。成功打印 PASS 并以 0
//! 退出，失败打印 FAIL 原因并以 1 退出。事件日志走 stderr。
//! 超时由 ORBIT_INTEROP_TIMEOUT_SECS 控制（默认 25）。
//!
//! 未设置 ORBIT_INTEROP=1 时直接退出 0，避免误连真实服务端。

use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use orbit_protocol::quic_client::{Event, Manager};

const CONN_ID: u64 = 1;
const TCP_PAYLOAD_LEN: usize = 200_000;

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u32).wrapping_mul(31).wrapping_add(seed as u32) as u8)
        .collect()
}

fn describe(ev: &Event) -> String {
    match ev {
        Event::Data(d) => format!("Data({} bytes)", d.len()),
        Event::UdpData(d) => format!("UdpData({} bytes)", d.len()),
        other => format!("{other:?}"),
    }
}

struct Harness {
    mgr: Manager,
    rx: mpsc::Receiver<(u64, Event)>,
    timeout: Duration,
}

impl Harness {
    fn next_event(&self, deadline: Instant) -> Result<Event, String> {
        let remain = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| "等待事件超时".to_string())?;
        match self.rx.recv_timeout(remain) {
            Ok((id, ev)) => {
                eprintln!("[interop] event conn={id} {}", describe(&ev));
                Ok(ev)
            }
            Err(_) => Err("等待事件超时".into()),
        }
    }

    fn wait_connected(&self) -> Result<(), String> {
        let deadline = Instant::now() + self.timeout;
        loop {
            match self.next_event(deadline)? {
                Event::Connected => return Ok(()),
                Event::Error(e) => return Err(format!("连接失败: {e}")),
                Event::Closed => return Err("连接在 Connected 前关闭".into()),
                _ => {}
            }
        }
    }

    fn run_tcp(&self, cfg: &str, host: &str, port: u16) -> Result<String, String> {
        self.run_tcp_id(CONN_ID, cfg, host, port)
    }

    fn run_tcp_id(
        &self,
        conn_id: u64,
        cfg: &str,
        host: &str,
        port: u16,
    ) -> Result<String, String> {
        let start = Instant::now();
        self.mgr.connect_tcp(conn_id, cfg, host, port)?;
        self.wait_connected()?;
        eprintln!(
            "[interop] conn={conn_id} Connected in {:?}",
            start.elapsed()
        );
        let payload_len = std::env::var("ORBIT_INTEROP_TCP_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(TCP_PAYLOAD_LEN);
        let payload = pattern(payload_len, 0x5a);
        let mut sent = 0usize;
        let mut received: Vec<u8> = Vec::with_capacity(payload.len());
        let deadline = Instant::now() + self.timeout;
        // 边发边收，避免 echo 回压与发送队列背压互相死等。
        while received.len() < payload.len() {
            if sent < payload.len() {
                let end = (sent + 16 * 1024).min(payload.len());
                match self.mgr.send(conn_id, payload[sent..end].to_vec()) {
                    Ok(true) => sent = end,
                    Ok(false) => {} // 背压：等事件（Data/Writable）
                    Err(e) => return Err(format!("send 失败: {e}")),
                }
            }
            match self.rx.recv_timeout(Duration::from_millis(200)) {
                Ok((_, Event::Data(d))) => received.extend_from_slice(&d),
                Ok((_, Event::Error(e))) => {
                    return Err(format!(
                        "传输中出错（已收 {}/{}）: {e}",
                        received.len(),
                        payload.len()
                    ))
                }
                Ok((_, Event::Closed)) => {
                    return Err(format!(
                        "传输中关闭（已收 {}/{}）",
                        received.len(),
                        payload.len()
                    ))
                }
                Ok((_, ev)) => eprintln!("[interop] event {}", describe(&ev)),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if Instant::now() > deadline {
                        return Err(format!(
                            "回显超时（已发 {sent}，已收 {}/{}）",
                            received.len(),
                            payload.len()
                        ));
                    }
                }
                Err(_) => return Err("事件通道断开".into()),
            }
        }
        if received != payload {
            let first_diff = received
                .iter()
                .zip(payload.iter())
                .position(|(a, b)| a != b)
                .unwrap_or(usize::MAX);
            return Err(format!("回显内容不一致，首个差异偏移 {first_diff}"));
        }
        // 半关闭：echo 服务见 EOF 后应关闭，期望收到 Closed。
        self.mgr.close_write(conn_id);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut closed = false;
        while Instant::now() < deadline {
            match self.next_event(deadline) {
                Ok(Event::Closed) => {
                    closed = true;
                    break;
                }
                Ok(Event::Error(e)) => {
                    eprintln!("[interop] 半关闭后 Error（不判失败）: {e}");
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        Ok(format!(
            "tcp echo {} bytes in {:?}, half-close closed={closed}",
            payload.len(),
            start.elapsed()
        ))
    }

    fn run_udp(&self, cfg: &str, host: &str, port: u16) -> Result<String, String> {
        let start = Instant::now();
        self.mgr.open_udp(CONN_ID, cfg, host, port)?;
        self.wait_connected()?;
        for (i, len) in [32usize, 512, 1200].into_iter().enumerate() {
            let payload = pattern(len, 0xa0 + i as u8);
            // UDP 无可靠语义：每包最多重发 3 次。
            let mut got: Option<Vec<u8>> = None;
            for attempt in 0..3 {
                self.mgr.send_udp(CONN_ID, payload.clone())?;
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline {
                    match self.next_event(deadline) {
                        Ok(Event::UdpData(d)) => {
                            got = Some(d.to_vec());
                            break;
                        }
                        Ok(Event::Error(e)) => {
                            return Err(format!("udp 出错: {e}"))
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                if got.is_some() {
                    break;
                }
                eprintln!("[interop] udp len={len} attempt={attempt} 无回包，重发");
            }
            match got {
                Some(d) if d == payload => {}
                Some(d) => {
                    return Err(format!(
                        "udp 回显不一致 len={len} got_len={}",
                        d.len()
                    ))
                }
                None => return Err(format!("udp len={len} 三次无回包")),
            }
        }
        self.mgr.cancel(CONN_ID);
        Ok(format!("udp echo 32/512/1200 bytes in {:?}", start.elapsed()))
    }
}

/// 已连接 UDP socket（ORBIT_INTEROP_UDP_PEER=ip:port 时注入）：
/// 某些沙箱禁止带显式目的地的 sendto/sendmsg、只允许
/// connect()+send，此时用它让 QUIC 握手至少到达真实服务端；
/// 正常环境不要设置，走 quinn 默认 socket。
#[derive(Debug)]
struct ConnectedUdpSocket {
    sock: tokio::net::UdpSocket,
    std_sock: std::net::UdpSocket,
    peer: std::net::SocketAddr,
}

#[derive(Debug)]
struct ConnectedPoller(tokio::net::UdpSocket);

impl quinn::UdpPoller for ConnectedPoller {
    fn poll_writable(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

impl quinn::AsyncUdpSocket for ConnectedUdpSocket {
    fn create_io_poller(
        self: Arc<Self>,
    ) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        // 复制底层 fd 给 poller（同一 socket 的就绪通知）。
        let dup = self.std_sock.try_clone().expect("dup udp socket");
        dup.set_nonblocking(true).expect("set_nonblocking");
        let dup = tokio::net::UdpSocket::from_std(dup).expect("from_std");
        Box::pin(ConnectedPoller(dup))
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        match self.sock.try_send(transmit.contents) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        let mut read_buf = tokio::io::ReadBuf::new(&mut bufs[0]);
        match self.sock.poll_recv(cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(())) => {
                meta[0] = quinn::udp::RecvMeta {
                    addr: self.peer,
                    len: read_buf.filled().len(),
                    stride: read_buf.filled().len(),
                    ecn: None,
                    dst_ip: None,
                };
                std::task::Poll::Ready(Ok(1))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.sock.local_addr()
    }

    fn may_fragment(&self) -> bool {
        false
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

fn main() {
    if std::env::var("ORBIT_INTEROP").as_deref() != Ok("1") {
        eprintln!("ORBIT_INTEROP!=1，跳过（见 docs/interop-testing.md）");
        return;
    }
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!(
            "usage: interop <tcp|udp> <cfg-json-file> <target-host> <target-port>"
        );
        std::process::exit(2);
    }
    let (mode, cfg_path, host) = (&args[1], &args[2], &args[3]);
    let port: u16 = args[4].parse().expect("target-port 应为 u16");
    let cfg = std::fs::read_to_string(cfg_path)
        .unwrap_or_else(|e| panic!("读 cfg {cfg_path} 失败: {e}"));
    let timeout = Duration::from_secs(
        std::env::var("ORBIT_INTEROP_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(25),
    );
    // ORBIT_INTEROP_REPEAT=n：同进程重复 TCP，每轮新建
    // Manager（新 QUIC 连接；进程级票据缓存保留，供
    // 0-RTT 恢复测试）。ORBIT_INTEROP_LOCAL_PORT 固定
    // 本地 UDP 端口（沙箱 shim 按对端过滤入站时复用同一
    // 源地址，见 docs/interop-testing.md）。
    let repeat: u64 = std::env::var("ORBIT_INTEROP_REPEAT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let make_harness = |timeout: Duration| -> Harness {
        let (tx, rx) = mpsc::channel::<(u64, Event)>();
        let sink = Arc::new(move |id: u64, ev: Event| {
            let _ = tx.send((id, ev));
        });
        let mgr = Manager::new(sink).expect("Manager::new 失败");
        if let Ok(peer) = std::env::var("ORBIT_INTEROP_UDP_PEER") {
            let peer: std::net::SocketAddr = peer
                .parse()
                .expect("ORBIT_INTEROP_UDP_PEER 应为 ip:port");
            let local_port: u16 =
                std::env::var("ORBIT_INTEROP_LOCAL_PORT")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
            mgr.set_socket_factory(Arc::new(move || {
                let bind: std::net::SocketAddr = if peer.is_ipv6() {
                    format!("[::]:{local_port}").parse().unwrap()
                } else {
                    format!("0.0.0.0:{local_port}").parse().unwrap()
                };
                // 上一轮 endpoint 释放端口可能滞后，重试绑定。
                let std_sock = {
                    let mut attempt = 0;
                    loop {
                        match std::net::UdpSocket::bind(bind) {
                            Ok(sock) => break sock,
                            Err(e) if attempt < 300 => {
                                attempt += 1;
                                std::thread::sleep(
                                    Duration::from_millis(100),
                                );
                                let _ = e;
                            }
                            Err(e) => panic!("bind udp: {e}"),
                        }
                    }
                };
                std_sock.connect(peer).expect("connect udp");
                std_sock
                    .set_nonblocking(true)
                    .expect("set_nonblocking");
                let dup =
                    std_sock.try_clone().expect("dup udp");
                let sock = tokio::net::UdpSocket::from_std(dup)
                    .expect("from_std");
                Arc::new(ConnectedUdpSocket {
                    sock,
                    std_sock,
                    peer,
                }) as Arc<dyn quinn::AsyncUdpSocket>
            }));
            eprintln!("[interop] 使用已连接 UDP socket -> {peer}");
        }
        Harness { mgr, rx, timeout }
    };
    let result = match mode.as_str() {
        "tcp" if repeat > 1 => {
            let mut last = String::new();
            let mut outcome = Ok(String::new());
            for i in 0..repeat {
                let harness = make_harness(timeout);
                match harness.run_tcp_id(CONN_ID, &cfg, host, port) {
                    Ok(msg) => {
                        eprintln!("[interop] repeat {i}: {msg}");
                        last = msg;
                    }
                    Err(e) => {
                        outcome = Err(format!("repeat {i}: {e}"));
                        break;
                    }
                }
                drop(harness);
                std::thread::sleep(Duration::from_secs(2));
            }
            outcome.map(|_| format!("repeat x{repeat}: {last}"))
        }
        "tcp" => make_harness(timeout).run_tcp(&cfg, host, port),
        "udp" => make_harness(timeout).run_udp(&cfg, host, port),
        other => Err(format!("未知 mode {other}")),
    };
    match result {
        Ok(msg) => println!("PASS {msg}"),
        Err(e) => {
            println!("FAIL {e}");
            std::process::exit(1);
        }
    }
}
