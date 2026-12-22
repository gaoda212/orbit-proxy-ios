/*
* tun2socks 内核 C 接口（Rust + smoltcp any_ip 实现）。
*
* 用途：把 TUN 进来的 IPv4/IPv6 TCP 包终结成字节流连接事件，交给
* 宿主（Swift Tunnel Extension）按规则转发到上游节点；内核生成的
* IP 包经 on_packet 回调交回宿主写入 packetFlow。UDP 不要喂进来。
*
* 线程模型（重要）：
* - 内核不是线程安全的。所有 tun2socks_* 函数必须在同一条串行队列
* 上调用（Swift 侧用一条 DispatchQueue 驱动，含定时器 poll）。
* - 回调在调用方线程上同步触发。回调内重入任何
* tun2socks_* 函数（包括 send/abort/poll），否则逻辑死锁/状态
* 错乱；宿主应在回调里只拷贝数据、登记状态，把后续动作投递到
* 串行队列异步执行。on_packet 内直接 writePackets 是安全的
* （不回调内核）。
*
* 内存所有权：
* - 回调传入的 packet/data/地址指针仅在回调期间有效，内核在回调
* 返回后即释放/复用；宿主需要保留时必须自行拷贝。宿主不负责
* 释放这些指针。
* - 喂入的 packet 与 send 的 data，内核在函数返回前已拷贝，
* 宿主可在返回后立即释放自己的缓冲。
* - ctx 指针由宿主拥有，内核只原样传回、不解引用；须保证其指向
* 的对象活到 tun2socks_destroy 之后。
* - tun2socks_create 返回的句柄由 tun2socks_destroy 释放，之后
* 不得再用。
*
* 时间：now_ms 为宿主单调时钟毫秒（如 DispatchTime uptime）。
* 喂包/send 内部已即时驱动协议栈；宿主另需按 tun2socks_poll
* 返回的延迟设定时器，处理无流量时的重传/超时/TIME-WAIT。
*
* 连接事件顺序：同一 id 先 on_new_connection，其后 on_data /
* on_read_closed / on_writable 任意交错，最后恰好一次 on_closed。
* on_new_connection 在 SYN-ACK 发出时触发，握手可能尚未完成；
* 此阶段 send 返回 0 并在可写时触发 on_writable。
*/
#ifndef TUN2SOCKS_H
#define TUN2SOCKS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tun2socks_kernel tun2socks_kernel;

/* 内核生成的完整 IP 包，宿主写入 packetFlow。ip_version 为 4 或 6
* （宿主自行映射 AF_INET / AF_INET6，避免平台常量差异）。 */
typedef void (*tun2socks_on_packet_fn)(void *ctx, const uint8_t *packet,
size_t len, int32_t ip_version);

/* 批量回包中的一包。ptr 仅在回调期间有效。 */
typedef struct {
const uint8_t *ptr;
size_t len;
int32_t ip_version;
int32_t reserved;
} tun2socks_packet_ref;

/* 批量回包：一轮 pump 生成的全部回包一次回调。经
* tun2socks_set_packet_batch_callback 设置后，on_packet
* 不再触发；传 NULL 恢复逐包回调。 */
typedef void (*tun2socks_on_packet_batch_fn)(
void *ctx, const tun2socks_packet_ref *packets, size_t count);

/* 新连接。dst 为客户端原本的目的地址（4 或 16 字节网络序，
* 可能是 Fake-IP，宿主负责还原域名），src 为客户端地址。 */
typedef void (*tun2socks_on_new_connection_fn)(void *ctx, uint64_t id,
const uint8_t *dst_addr,
size_t dst_len,
uint16_t dst_port,
const uint8_t *src_addr,
size_t src_len,
uint16_t src_port);

/* 客户端数据（已按序重组）。转发慢时用 set_read_paused 背压。 */
typedef void (*tun2socks_on_data_fn)(void *ctx, uint64_t id,
const uint8_t *data, size_t len);

/* 客户端已半关闭（FIN 且数据交付完毕）：宿主半关闭上游写方向，
* 仍可继续 send，直到 on_closed。 */
typedef void (*tun2socks_on_read_closed_fn)(void *ctx, uint64_t id);

/* 此前 send 未被完全接受，现在可重试。 */
typedef void (*tun2socks_on_writable_fn)(void *ctx, uint64_t id);

/* 连接结束。reason: 0=正常挥手, 1=对端 RST, 2=宿主 abort/半开回收。 */
typedef void (*tun2socks_on_closed_fn)(void *ctx, uint64_t id, int32_t reason);

/*
* 创建内核。on_packet / on_new_connection / on_data 不可为 NULL，
* 其余可为 NULL。mtu 须与 TUN 设置一致（Orbit 为 1500）。
* 失败返回 NULL。
*/
tun2socks_kernel *tun2socks_create(void *ctx, uint32_t mtu,
tun2socks_on_packet_fn on_packet,
tun2socks_on_new_connection_fn on_new_connection,
tun2socks_on_data_fn on_data,
tun2socks_on_read_closed_fn on_read_closed,
tun2socks_on_writable_fn on_writable,
tun2socks_on_closed_fn on_closed);

/* 销毁内核。进行中的连接直接消失、不发 RST；宿主应先停包泵。 */
void tun2socks_destroy(tun2socks_kernel *kernel);

/*
* 喂入一个 TUN IP 包（仅 TCP）。
* 返回 0=已接受, 1=非 TCP, 2=格式非法丢弃, 3=连接数达上限丢弃
* （客户端会重传 SYN）, -1=参数错误, -100=内部 panic（销毁重建）。
*/
int32_t tun2socks_input_packet(tun2socks_kernel *kernel,
const uint8_t *packet, size_t len,
int64_t now_ms);

/*
* 批量喂入 TUN 包：buffer 为多包拼接，lens 为每包长度
* （count 项）。同分片多包只驱动一次协议栈 poll，语义与
* 逐包喂入一致（每连接包序不变；跨连接事件顺序可能不同）。
* out_counts（可为 NULL）依次写入 accepted / not_tcp /
* malformed / dropped_full 计数。返回 0 成功；-1 参数错误
* （count>256、总字节>1MiB、单包>65535）；-100 panic。
* 宿主应按 64 包/256KB 分块，封顶队列占用与瞬时内存。
*/
int32_t tun2socks_input_packets(tun2socks_kernel *kernel,
const uint8_t *buffer,
const uint32_t *lens, size_t count,
int64_t now_ms, uint32_t *out_counts);

/* 设置批量回包回调（见 tun2socks_on_packet_batch_fn）。
* ctx 须与 create 时一致。0 成功，-1 参数错误，-100 panic。 */
int32_t tun2socks_set_packet_batch_callback(
tun2socks_kernel *kernel, void *ctx,
tun2socks_on_packet_batch_fn on_packet_batch);

/*
* 驱动定时器（重传/keep-alive/超时/TIME-WAIT/半开回收）。
* 返回下一次 poll 的建议延迟毫秒数；-1=无需定时器；-100=panic。
* 宿主在每次喂包/send 后也应调用本函数刷新定时器。
*/
int64_t tun2socks_poll(tun2socks_kernel *kernel, int64_t now_ms);

/*
* 回送上游数据。返回被接受字节数（>=0，可能小于 len，剩余部分
* 等 on_writable 后重试）；-1=连接不存在/已不可写；-100=panic。
*/
int64_t tun2socks_send(tun2socks_kernel *kernel, uint64_t id,
const uint8_t *data, size_t len, int64_t now_ms);

/* 半关闭写方向（排队数据发完后 FIN，仍可接收）。0 成功，-1 不存在。 */
int32_t tun2socks_close_write(tun2socks_kernel *kernel, uint64_t id,
int64_t now_ms);

/* 立即拆除并发 RST（如规则 REJECT、上游建连失败）。0 成功，-1 不存在。 */
int32_t tun2socks_abort(tun2socks_kernel *kernel, uint64_t id,
int64_t now_ms);

/* 背压：paused 非 0 时暂停交付该连接 on_data（窗口关闭，客户端降速）。 */
int32_t tun2socks_set_read_paused(tun2socks_kernel *kernel, uint64_t id,
int32_t paused, int64_t now_ms);

/* 当前活跃连接数（诊断用）。 */
size_t tun2socks_connection_count(const tun2socks_kernel *kernel);

/*
* 内核运行计数（单调递增，current_connections 为当前值）。
* 宿主每分钟采样一次，与扩展 resident memory 一起记录，
* 用于定位内存增长与流量/连接数的相关性（Usage Timeline 式）。
*/
typedef struct {
uint64_t packets_in;
uint64_t bytes_in;
uint64_t packets_out;
uint64_t bytes_out;
uint64_t data_bytes_to_host;
uint64_t send_bytes_accepted;
uint64_t connections_opened;
uint64_t connections_closed;
uint64_t peak_connections;
uint64_t current_connections;
uint64_t dropped_full;
uint64_t dropped_malformed;
uint64_t full_scans;
uint64_t targeted_scans;
uint64_t input_batch_calls;
uint64_t packet_batch_callbacks;
} tun2socks_stats_t;

/* 读取运行计数快照。0 成功，-1 参数错误，-100 panic。 */
int32_t tun2socks_stats(const tun2socks_kernel *kernel,
tun2socks_stats_t *out);

#ifdef __cplusplus
}
#endif

#endif /* TUN2SOCKS_H */
