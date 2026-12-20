//! 节点主机名解析缓存（进程级）。
//!
//! 此前每次 dial 都走 `tokio::net::lookup_host`（阻塞线程池 +
//! 系统解析器往返）；同节点反复建连（Snell/REALITY 每连接一拨、
//! QUIC/TT 重拨）重复付出解析延迟，且解析失败/抖动直接变成
//! 建连失败。缓存正结果 60 秒：命中只克隆一个小的
//! `Vec<SocketAddr>`（SocketAddr 为 Copy），不进阻塞线程池。
//!
//! 取舍与上限（50MB 扩展内存）：
//! - 条目上限 128，超限先清过期、再淘汰最旧写入的一条；
//!   每条仅 host 字符串 + 若干 SocketAddr，总量可忽略。
//! - 只缓存正结果，解析失败不缓存（下次立即重试）。
//! - IP 字面量直接构造 SocketAddr，不查表不解析。
//! - 60 秒 TTL 内节点 IP 变更会拨旧地址：调用方拨号失败后应
//!   调 [`invalidate`] 清掉该条目，下一次建连重新解析（各
//!   dial 路径已在全部地址失败时失效，避免粘住坏地址）。
//! - 不做 in-flight 合并：并发首拨可能重复解析一次，换取
//!   无锁等待、无跨 await 持锁的简单性。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(60);
const MAX_ENTRIES: usize = 128;

struct Entry {
    addrs: Vec<SocketAddr>,
    inserted: Instant,
}

fn cache() -> &'static Mutex<HashMap<(String, u16), Entry>> {
    static CACHE: std::sync::OnceLock<
        Mutex<HashMap<(String, u16), Entry>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 解析 host:port 为地址列表（缓存命中直接返回）。
/// 错误文案保持「解析 {host} 失败：…」与原 lookup_host 路径一致。
pub async fn lookup(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    // 主机名大小写不敏感；统一小写做键，避免重复条目。
    let key = (host.to_ascii_lowercase(), port);
    if let Ok(guard) = cache().lock() {
        if let Some(entry) = guard.get(&key) {
            if entry.inserted.elapsed() < TTL {
                return Ok(entry.addrs.clone());
            }
        }
    }
    let mut addrs: Vec<SocketAddr> =
        tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| format!("解析 {host} 失败：{e}"))?
            .collect();
    // 地址列表封顶：拨号逐个尝试，超长列表只拖慢失败路径。
    addrs.truncate(16);
    if addrs.is_empty() {
        return Err(format!("解析 {host} 无结果"));
    }
    if let Ok(mut guard) = cache().lock() {
        if guard.len() >= MAX_ENTRIES && !guard.contains_key(&key) {
            guard.retain(|_, e| e.inserted.elapsed() < TTL);
            if guard.len() >= MAX_ENTRIES {
                // 淘汰最旧写入的一条（128 条线性扫描只发生在
                // 满表写入时，不在命中热路径上）。
                if let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, e)| e.inserted)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest);
                }
            }
        }
        guard.insert(
            key,
            Entry {
                addrs: addrs.clone(),
                inserted: Instant::now(),
            },
        );
    }
    Ok(addrs)
}

/// 拨号全部失败时失效条目，下一次建连重新解析。
pub fn invalidate(host: &str, port: u16) {
    if host.parse::<IpAddr>().is_ok() {
        return;
    }
    if let Ok(mut guard) = cache().lock() {
        guard.remove(&(host.to_ascii_lowercase(), port));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ip_literal_bypasses_cache() {
        let addrs = lookup("127.0.0.1", 8443).await.unwrap();
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].port(), 8443);
        let addrs = lookup("::1", 443).await.unwrap();
        assert!(addrs[0].is_ipv6());
    }

    #[tokio::test]
    async fn localhost_cached_and_invalidated() {
        let first = lookup("localhost", 0).await.unwrap();
        assert!(!first.is_empty());
        let second = lookup("LOCALHOST", 0).await.unwrap();
        assert_eq!(first, second);
        invalidate("localhost", 0);
        let third = lookup("localhost", 0).await.unwrap();
        assert!(!third.is_empty());
    }
}
