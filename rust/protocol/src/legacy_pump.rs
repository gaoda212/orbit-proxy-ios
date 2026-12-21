//! SS/Trojan/VMess（Rust 迁移）通用泵：把 BoxStream / UDP
//! 会话接到 Manager 事件模型（Connected/Data/UdpData/Closed/
//! Error/Writable），与 Snell run_tcp/run_udp 同语义：发送队列
//! 有界、背压、半关闭、取消即关。缓冲上限守 Tunnel 内存。

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::chain::BoxStream;
use crate::config::{NodeConfig, ProtocolKind};
use crate::quic_client::{Event, EventSink, SocketFactory, StreamCmd};

const READ_CHUNK: usize = 32 * 1024;

fn ss_cfg(cfg: &NodeConfig) -> crate::shadowsocks::SsConfig {
    crate::shadowsocks::SsConfig {
        method: cfg.ss_method.clone(),
        password: cfg.password.clone(),
        plugin: cfg.ss_plugin.clone(),
        plugin_opts: cfg.ss_plugin_opts.clone(),
    }
}

fn tv_cfg(cfg: &NodeConfig) -> crate::trojan_vmess::TrojanVmessConfig {
    TrojanVmessConfig {
        transport: cfg.transport.clone(),
        ws_path: cfg.ws_path.clone(),
        ws_host: cfg.ws_host.clone(),
        grpc_service_name: cfg.grpc_service_name.clone(),
        security: cfg.security.clone(),
        vmess_security: cfg.vmess_security.clone(),
        alter_id: cfg.alter_id,
    }
}

use crate::trojan_vmess::TrojanVmessConfig;

pub async fn connect(
    cfg: &NodeConfig,
    host: &str,
    port: u16,
) -> Result<BoxStream, String> {
    connect_with_factory(cfg, host, port, None).await
}

pub async fn connect_with_factory(
    cfg: &NodeConfig,
    host: &str,
    port: u16,
    socket_factory: Option<SocketFactory>,
) -> Result<BoxStream, String> {
    match cfg.protocol {
        ProtocolKind::Ss => {
            crate::shadowsocks::connect_stream(cfg, &ss_cfg(cfg), host, port)
                .await
        }
        ProtocolKind::Trojan => {
            crate::trojan_vmess::trojan_connect_stream(
                cfg,
                &tv_cfg(cfg),
                host,
                port,
            )
            .await
        }
        ProtocolKind::Vmess => {
            crate::trojan_vmess::vmess_connect_stream(
                cfg,
                &tv_cfg(cfg),
                host,
                port,
            )
            .await
        }
        ProtocolKind::Anytls
        | ProtocolKind::H2connect
        | ProtocolKind::Naive
        | ProtocolKind::Ssh
        | ProtocolKind::Ssr => {
            crate::extra::connect_stream(cfg, host, port, socket_factory)
                .await
        }
        ProtocolKind::Vless => {
            crate::trojan_vmess::connect_vless_stream(cfg, host, port)
                .await
        }
        // https / socks5-tls 主节点（Chromium/none 指纹
        // 路由）：与 underlying 前置共用 connect_via。
        ProtocolKind::Socks5 | ProtocolKind::Http => {
            Box::pin(crate::chain::connect_via(cfg, host, port, 0))
                .await
        }
        _ => Err("legacy_pump 不分派该协议".into()),
    }
}

pub async fn run_tcp(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    rx: mpsc::Receiver<StreamCmd>,
) {
    run_tcp_with_factory(sink, conn_id, cfg, target_host, target_port, rx, None)
        .await
}

pub async fn run_tcp_with_factory(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    rx: mpsc::Receiver<StreamCmd>,
    socket_factory: Option<SocketFactory>,
) {
    let stream = match connect_with_factory(
        &cfg,
        &target_host,
        target_port,
        socket_factory,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            sink(conn_id, Event::Error(e));
            return;
        }
    };
    sink(conn_id, Event::Connected);
    run_tcp_stream(sink, conn_id, stream, rx).await;
}

/// TCP 泵主体（Connected 已上报后）：半关闭（CloseWrite）
/// 后仍继续观察命令通道——此前 cmd 分支以 write_open
/// 为守卫，半关闭后 Cancel/通道关闭永远观察不到，
/// 对端不关读方向时任务与连接无限滞留。半关闭后到达
/// 的 Data 直接丢弃（写方向已关），CloseWrite 幂等。
async fn run_tcp_stream(
    sink: EventSink,
    conn_id: u64,
    mut stream: BoxStream,
    mut rx: mpsc::Receiver<StreamCmd>,
) {
    // 读缓冲 BytesMut：read_buf 直接写入其空余容量，
    // split().freeze() 零拷贝交付（此前固定 Vec 读 +
    // copy_from_slice 每块多一次整块拷贝与分配）。
    // select 取消 read_buf future 时未消费字节不丢失：
    // poll_read 返回 Pending 前不填充（AsyncRead 契约），
    // BytesMut 长度保持 0，下一轮复用同一容量。
    let mut read_buf = BytesMut::with_capacity(READ_CHUNK);
    // 写批容器跨轮复用，避免每批分配 Vec。
    let mut batch: Vec<Vec<u8>> = Vec::new();
    // 小块合并缓冲（见下方合并条件），同样跨轮复用。
    let mut coalesce: Vec<u8> = Vec::new();
    let mut write_open = true;
    loop {
        if read_buf.capacity() < READ_CHUNK {
            read_buf.reserve(READ_CHUNK - read_buf.capacity());
        }
        tokio::select! {
            read = stream.read_buf(&mut read_buf) => {
                match read {
                    Ok(0) => { sink(conn_id, Event::Closed); return; }
                    Ok(_) => sink(conn_id, Event::Data(
                        read_buf.split().freeze())),
                    Err(e) => {
                        sink(conn_id, Event::Error(format!("读取失败：{e}")));
                        return;
                    }
                }
            }
            cmd = rx.recv() => {
                match cmd {
                    Some(StreamCmd::Data(_)) if !write_open => {
                        // 半关闭后数据丢弃；继续观察 Cancel。
                    }
                    Some(StreamCmd::Data(data)) => {
                        // 批处理：排空已入队写命令一并写出，
                        // 只 flush 一次；Writable 只在队列
                        // 排空时发（背压恢复语义不变，减少
                        // 事件抖动与 flush 次数）。单批总量
                        // 封顶 256KiB：此前最多 16 块×64KiB
                        // 一次写完才回 select，读方向被写
                        // 阻塞期间饿死、回程延迟被放大；
                        // 余量留队列下一轮立即继续。
                        batch.clear();
                        let mut total = data.len();
                        batch.push(data);
                        let mut close_after = false;
                        while batch.len()
                            < crate::quic_client::SEND_QUEUE_CHUNKS
                            && total < 256 * 1024
                        {
                            match rx.try_recv() {
                                Ok(StreamCmd::Data(extra)) => {
                                    total += extra.len();
                                    batch.push(extra)
                                }
                                Ok(StreamCmd::CloseWrite) => {
                                    close_after = true;
                                    break;
                                }
                                Ok(StreamCmd::Cancel) => return,
                                Err(_) => break,
                            }
                        }
                        // 小块合并：多块且总量 <=64KiB 时拼
                        // 成一次 write_all——每块单独写会
                        // 逐块产生 TLS record / AEAD 分块 /
                        // 系统调用（TUN 侧常见 ~1.4KiB 块，
                        // 一批可达 16 次）；合并的 memcpy
                        // 远小于逐块加密与 syscall 开销。
                        // 大块不合并，避免整批拷贝。
                        let write_result = if batch.len() > 1
                            && total <= 64 * 1024
                        {
                            coalesce.clear();
                            for data in &batch {
                                coalesce.extend_from_slice(data);
                            }
                            stream.write_all(&coalesce).await
                        } else {
                            let mut result = Ok(());
                            for data in &batch {
                                result =
                                    stream.write_all(data).await;
                                if result.is_err() {
                                    break;
                                }
                            }
                            result
                        };
                        if let Err(e) = write_result {
                            sink(conn_id, Event::Error(
                                format!("发送失败：{e}")));
                            return;
                        }
                        if let Err(e) = stream.flush().await {
                            sink(conn_id, Event::Error(
                                format!("发送失败：{e}")));
                            return;
                        }
                        if close_after {
                            write_open = false;
                            let _ = stream.shutdown().await;
                        } else if rx.is_empty() {
                            sink(conn_id, Event::Writable);
                        }
                    }
                    Some(StreamCmd::CloseWrite) => {
                        if write_open {
                            write_open = false;
                            let _ = stream.shutdown().await;
                        }
                    }
                    Some(StreamCmd::Cancel) | None => return,
                }
            }
        }
    }
}

/// UDP 会话统一形状（SS 单包 / Trojan·VMess ASSOCIATE 流）。
enum UdpKind {
    Ss(crate::shadowsocks::SsUdp),
    Trojan(crate::trojan_vmess::TrojanUdp),
    Vmess(crate::trojan_vmess::VmessUdp),
    Vless(crate::trojan_vmess::VlessUdp),
    Extra(crate::extra::ExtraUdp),
}

impl UdpKind {
    async fn send_to(
        &self,
        host: &str,
        port: u16,
        data: &[u8],
    ) -> Result<(), String> {
        match self {
            UdpKind::Ss(u) => u.send_to(host, port, data).await,
            UdpKind::Trojan(u) => u.send_to(host, port, data).await,
            UdpKind::Vmess(u) => u.send_to(host, port, data).await,
            UdpKind::Vless(u) => u.send_to(host, port, data).await,
            UdpKind::Extra(u) => u.send_to(host, port, data).await,
        }
    }
    async fn recv(&self) -> Result<(String, u16, Vec<u8>), String> {
        match self {
            UdpKind::Ss(u) => u.recv().await,
            UdpKind::Trojan(u) => u.recv().await,
            UdpKind::Vmess(u) => u.recv().await,
            UdpKind::Vless(u) => u.recv().await,
            UdpKind::Extra(u) => u.recv().await,
        }
    }
}

pub async fn run_udp(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    let udp = match cfg.protocol {
        ProtocolKind::Ss => {
            crate::shadowsocks::open_udp(&cfg, &ss_cfg(&cfg))
                .await
                .map(UdpKind::Ss)
        }
        ProtocolKind::Trojan => {
            crate::trojan_vmess::trojan_open_udp(&cfg, &tv_cfg(&cfg))
                .await
                .map(UdpKind::Trojan)
        }
        ProtocolKind::Vmess => {
            crate::trojan_vmess::vmess_open_udp(&cfg, &tv_cfg(&cfg))
                .await
                .map(UdpKind::Vmess)
        }
        ProtocolKind::Vless => {
            crate::trojan_vmess::vless_open_udp(
                &cfg,
                &target_host,
                target_port,
            )
            .await
            .map(UdpKind::Vless)
        }
        ProtocolKind::Anytls
        | ProtocolKind::H2connect
        | ProtocolKind::Naive
        | ProtocolKind::Ssh
        | ProtocolKind::Ssr => {
            crate::extra::open_udp(&cfg, &target_host, target_port)
                .await
                .map(UdpKind::Extra)
        }
        _ => Err("legacy_pump UDP 不分派该协议".into()),
    };
    let udp = match udp {
        Ok(u) => u,
        Err(e) => {
            sink(conn_id, Event::Error(e));
            return;
        }
    };
    sink(conn_id, Event::Connected);
    // SS UDP 为无状态单包编解码：单个坏包（伪造/截断/
    // 解密校验失败）或单包发送失败只丢该包，不得终止
    // 整个会话（此前任一错误即 Error+退出，一包垃圾
    // 就能打死会话）。Trojan/VMess ASSOCIATE 为流式
    // 会话，错误仍为致命。
    let single_packet_tolerant = cfg.protocol == ProtocolKind::Ss;
    loop {
        tokio::select! {
            pkt = rx.recv() => {
                match pkt {
                    Some(first) => {
                        // 批量排空已入队数据报再回 select：
                        // 此前每包一轮 select，recv future
                        // 每轮重建并被 poll（SS 路径曾每轮
                        // 分配 64KiB 接收缓冲）。上限 32 包
                        // 防发送饿死接收方向。
                        let mut data = first;
                        let mut sent = 0usize;
                        loop {
                            if let Err(e) = udp
                                .send_to(
                                    &target_host,
                                    target_port,
                                    &data,
                                )
                                .await
                            {
                                if single_packet_tolerant {
                                    // 丢该包，继续本批其余包。
                                } else {
                                    sink(conn_id, Event::Error(e));
                                    return;
                                }
                            }
                            sent += 1;
                            if sent >= 32 {
                                break;
                            }
                            match rx.try_recv() {
                                Ok(next) => data = next,
                                Err(_) => break,
                            }
                        }
                    }
                    None => return,
                }
            }
            recv = udp.recv() => {
                match recv {
                    Ok((_host, _port, data)) => {
                        sink(conn_id, Event::UdpData(Bytes::from(data)));
                    }
                    Err(e) => {
                        if single_packet_tolerant {
                            continue;
                        }
                        sink(conn_id, Event::Error(e));
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn cancel_observable_after_half_close() {
        let (client, mut peer) = tokio::io::duplex(4096);
        let events: Arc<Mutex<Vec<Event>>> = Arc::default();
        let sink_events = events.clone();
        let sink: EventSink = Arc::new(move |_, event| {
            sink_events.lock().unwrap().push(event);
        });
        let (tx, rx) = mpsc::channel::<StreamCmd>(8);
        let task = tokio::spawn(run_tcp_stream(
            sink,
            7,
            Box::pin(client),
            rx,
        ));
        // 半关闭：peer 应看到 EOF，但 peer 不关读方向。
        tx.send(StreamCmd::CloseWrite).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            peer.read(&mut buf),
        )
        .await
        .expect("peer 未看到半关闭 EOF")
        .unwrap();
        assert_eq!(n, 0);
        // 半关闭后 Data 丢弃、重复 CloseWrite 幂等，
        // Cancel 必须仍可观察并结束任务（此前守卫
        // write_open 使 Cancel 永远观察不到）。
        tx.send(StreamCmd::Data(vec![1, 2, 3])).await.unwrap();
        tx.send(StreamCmd::CloseWrite).await.unwrap();
        tx.send(StreamCmd::Cancel).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("半关闭后 Cancel 未结束泵任务")
            .unwrap();
    }

    #[tokio::test]
    async fn small_chunks_coalesced_and_readback() {
        let (client, mut peer) = tokio::io::duplex(4096);
        let events: Arc<Mutex<Vec<Event>>> = Arc::default();
        let sink_events = events.clone();
        let sink: EventSink = Arc::new(move |_, event| {
            sink_events.lock().unwrap().push(event);
        });
        let (tx, rx) = mpsc::channel::<StreamCmd>(8);
        let task = tokio::spawn(run_tcp_stream(
            sink,
            11,
            Box::pin(client),
            rx,
        ));
        // 三个小块入队后应完整到达对端（合并写不丢序）。
        for chunk in [b"aa".as_slice(), b"bbb", b"c"] {
            tx.send(StreamCmd::Data(chunk.to_vec()))
                .await
                .unwrap();
        }
        let mut got = [0u8; 6];
        peer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"aabbbc");
        // 回程数据经 BytesMut 零拷贝路径交付。
        peer.write_all(b"pong").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100))
            .await;
        let data: Vec<u8> = events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                Event::Data(d) => Some(d.to_vec()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .concat();
        assert_eq!(data, b"pong");
        tx.send(StreamCmd::Cancel).await.unwrap();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            task,
        )
        .await;
    }

    #[tokio::test]
    async fn ss_udp_single_bad_packet_does_not_kill_session() {
        // 假 SS UDP 服务端：先回垃圾包，再把客户端原包
        // echo 回去（同格式可被客户端解码出原 payload）。
        // 环境预检：UDP loopback 不可用（沙箱限制）时
        // 跳过，CI/真机正常执行（与既有回环测试同式）。
        if let Ok(probe) =
            tokio::net::UdpSocket::bind("127.0.0.1:0").await
        {
            let addr = probe.local_addr().unwrap();
            let mut b = [0u8; 8];
            let ok = probe.send_to(b"ping", addr).await.is_ok()
                && tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    probe.recv_from(&mut b),
                )
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
            if !ok {
                eprintln!("UDP loopback 不可用，跳过 SS UDP 测试");
                return;
            }
        }
        let server = match tokio::net::UdpSocket::bind("127.0.0.1:0").await
        {
            Ok(socket) => socket,
            Err(_) => return,
        };
        let server_addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((n, from)) = server.recv_from(&mut buf).await
                else {
                    break;
                };
                let packet = buf[..n].to_vec();
                let _ = server.send_to(b"junk-not-ss", from).await;
                let _ = server.send_to(&packet, from).await;
            }
        });
        let cfg = NodeConfig::parse(&format!(
            r#"{{"protocol":"ss","host":"127.0.0.1","port":{},
                "ss_method":"aes-256-gcm","password":"pw-test"}}"#,
            server_addr.port()
        ))
        .unwrap();
        let (event_tx, mut event_rx) =
            mpsc::unbounded_channel::<Event>();
        let sink: EventSink = Arc::new(move |_, event| {
            let _ = event_tx.send(event);
        });
        let (tx, rx) = mpsc::channel::<Vec<u8>>(8);
        let task = tokio::spawn(run_udp(
            sink,
            9,
            cfg,
            "8.8.8.8".into(),
            53,
            rx,
        ));
        // 连发两包：每包都先收到垃圾包再收到 echo，
        // 会话不得因垃圾包终止。
        for payload in [b"first".as_slice(), b"second".as_slice()] {
            tx.send(payload.to_vec()).await.unwrap();
            let mut got = None;
            let deadline = tokio::time::Instant::now()
                + std::time::Duration::from_secs(3);
            while got.is_none() {
                match tokio::time::timeout_at(deadline, event_rx.recv())
                    .await
                {
                    Ok(Some(Event::UdpData(data))) => {
                        got = Some(data.to_vec())
                    }
                    Ok(Some(Event::Connected)) => continue,
                    Ok(Some(other)) => {
                        panic!("不应出现事件 {other:?}（坏包终止了会话？）")
                    }
                    _ => break,
                }
            }
            assert_eq!(
                got.as_deref(),
                Some(payload),
                "坏包后应仍收到 echo（会话存活）"
            );
        }
        drop(tx);
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            task,
        )
        .await;
        server_task.abort();
    }
}
