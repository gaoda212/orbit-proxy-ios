//! SS/Trojan/VMess（Rust 迁移）通用泵：把 BoxStream / UDP
//! 会话接到 Manager 事件模型（Connected/Data/UdpData/Closed/
//! Error/Writable），与 Snell run_tcp/run_udp 同语义：发送队列
//! 有界、背压、半关闭、取消即关。缓冲上限守 Tunnel 内存。

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::chain::BoxStream;
use crate::config::{NodeConfig, ProtocolKind};
use crate::quic_client::{Event, EventSink, StreamCmd};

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
        _ => Err("legacy_pump 仅分派 ss/trojan/vmess".into()),
    }
}

pub async fn run_tcp(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<StreamCmd>,
) {
    let mut stream = match connect(&cfg, &target_host, target_port).await {
        Ok(s) => s,
        Err(e) => {
            sink(conn_id, Event::Error(e));
            return;
        }
    };
    sink(conn_id, Event::Connected);
    let mut buf = vec![0u8; READ_CHUNK];
    let mut write_open = true;
    loop {
        tokio::select! {
            read = stream.read(&mut buf) => {
                match read {
                    Ok(0) => { sink(conn_id, Event::Closed); return; }
                    Ok(n) => sink(conn_id, Event::Data(
                        Bytes::copy_from_slice(&buf[..n]))),
                    Err(e) => {
                        sink(conn_id, Event::Error(format!("读取失败：{e}")));
                        return;
                    }
                }
            }
            cmd = rx.recv(), if write_open => {
                match cmd {
                    Some(StreamCmd::Data(data)) => {
                        // 批处理：排空已入队写命令一并写出，
                        // 只 flush 一次；Writable 只在队列
                        // 排空时发（背压恢复语义不变，减少
                        // 事件抖动与 flush 次数）。
                        let mut batch = vec![data];
                        let mut close_after = false;
                        while batch.len()
                            < crate::quic_client::SEND_QUEUE_CHUNKS
                        {
                            match rx.try_recv() {
                                Ok(StreamCmd::Data(extra)) => {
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
                        for data in &batch {
                            if let Err(e) =
                                stream.write_all(data).await
                            {
                                sink(conn_id, Event::Error(
                                    format!("发送失败：{e}")));
                                return;
                            }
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
                        write_open = false;
                        let _ = stream.shutdown().await;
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
        }
    }
    async fn recv(&self) -> Result<(String, u16, Vec<u8>), String> {
        match self {
            UdpKind::Ss(u) => u.recv().await,
            UdpKind::Trojan(u) => u.recv().await,
            UdpKind::Vmess(u) => u.recv().await,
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
        _ => Err("legacy_pump 仅分派 ss/trojan/vmess".into()),
    };
    let udp = match udp {
        Ok(u) => u,
        Err(e) => {
            sink(conn_id, Event::Error(e));
            return;
        }
    };
    sink(conn_id, Event::Connected);
    loop {
        tokio::select! {
            pkt = rx.recv() => {
                match pkt {
                    Some(data) => {
                        if let Err(e) = udp
                            .send_to(&target_host, target_port, &data)
                            .await
                        {
                            sink(conn_id, Event::Error(e));
                            return;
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
                        sink(conn_id, Event::Error(e));
                        return;
                    }
                }
            }
        }
    }
}
