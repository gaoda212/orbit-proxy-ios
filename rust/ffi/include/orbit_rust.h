// Orbit Rust 静态库统一 FFI 头（liborbit_rust.a）。
// tun2socks 内核符号见 rust/tun2socks/include/tun2socks.h；
// 本头声明 protocols 部分（Vision / Hysteria2 / TUIC / Snell /
// WireGuard / Tailscale 子集 / TrustTunnel；ABI 不随协议增减变化，
// 节点配置经 JSON 的 protocol 字段区分）。
// Swift 侧以 @_silgen_name 直接声明，不依赖 bridging header。
#ifndef ORBIT_RUST_H
#define ORBIT_RUST_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// bit0=tun2socks 编入，bit1=protocols 编入，
// bit2=content-coding 编入（恒为 1）。
uint32_t orbit_rust_features(void);

// ---- HTTP Content-Encoding 编解码（br/zstd）----
// 无条件编入静态库：任一 Rust 开关开启时可用。
// coding: 1=br(Brotli) 2=zstd。max_decoded 为解码
// 输出上限（内部再钳 64MiB；zstd 窗口 >8MiB 拒绝，
// 见 rust/content-coding）。*ok=1 成功（返回明文，
// 可能为空）；*ok=0 失败/不支持/超限（返回空
// buffer，调用方透传原始 body）。编码按原
// Content-Encoding 重新压缩：输入上限 4MiB、
// max_encoded 为输出上限（内部再钳输入+1/8+64KiB）；
// *ok=0 时调用方回退 identity 并剥 Content-Encoding。
// 成功 buffer 须用 orbit_coding_buffer_free 释放。
typedef struct {
  uint8_t *ptr;
  size_t len;
  size_t cap;
} OrbitCodingBuffer;

OrbitCodingBuffer orbit_coding_decode(int32_t coding,
                                      const uint8_t *data,
                                      size_t len,
                                      size_t max_decoded,
                                      int32_t *ok);
OrbitCodingBuffer orbit_coding_encode(int32_t coding,
                                      const uint8_t *data,
                                      size_t len,
                                      size_t max_encoded,
                                      int32_t *ok);
void orbit_coding_buffer_free(OrbitCodingBuffer buf);

// ---- 统一连接事件模型 ----
// event_type: 1=Connected 2=Data 3=UdpData 4=Closed
//             5=Error(data=UTF-8 消息) 6=Writable(背压解除)
//             7=Inbound(accept-incoming 入站，
//               data="dst:port" UTF-8，IPv6 带方括号)
// 回调在 Rust runtime 线程触发：只拷贝数据/登记状态，勿重入 FFI。
typedef void (*ScEventCallback)(void *ctx, uint64_t conn_id,
                                int32_t event_type, const uint8_t *data,
                                size_t len);

uint32_t sc_proto_abi_version(void);
const char *sc_proto_last_error(void);

void *sc_proto_create(void *ctx, ScEventCallback on_event);
void sc_proto_destroy(void *handle);

// cfg_json: 节点配置 JSON（未知字段明确报错）。返回 0 成功，负数失败
// （详情 sc_proto_last_error）。连接结果经事件上报。
int32_t sc_proto_connect_tcp(void *handle, uint64_t conn_id,
                             const char *cfg_json, const char *target_host,
                             uint16_t target_port);
// WireGuard 握手探活：结果经 Connected/Error 事件上报。
int32_t sc_proto_probe_handshake(void *handle, uint64_t conn_id,
                                 const char *cfg_json);
int32_t sc_proto_open_udp(void *handle, uint64_t conn_id,
                          const char *cfg_json, const char *target_host,
                          uint16_t target_port);
// 0=已入队，-2=队列满背压（等 Writable 后重试），-3=会话不存在。
int32_t sc_proto_send(void *handle, uint64_t conn_id, const uint8_t *data,
                      size_t len);
int32_t sc_proto_send_udp(void *handle, uint64_t conn_id, const uint8_t *data,
                          size_t len);
void sc_proto_close_write(void *handle, uint64_t conn_id);
void sc_proto_cancel(void *handle, uint64_t conn_id);

// ---- Vision 同步变换 ----
typedef struct {
  uint8_t *ptr;
  size_t len;
  size_t cap;
} ScBuffer;

void sc_buffer_free(ScBuffer buf);

void *sc_vision_create(const uint8_t *uuid16);
void sc_vision_destroy(void *handle);
ScBuffer sc_vision_encode(void *handle, const uint8_t *data, size_t len);
ScBuffer sc_vision_finish(void *handle);
// *ok=1 成功（返回 payload，可能为空）；*ok=0 协议错误。
ScBuffer sc_vision_decode(void *handle, const uint8_t *data, size_t len,
                          int32_t *ok);
// VLESS addon protobuf（flow 字符串）。
ScBuffer sc_vless_addon(const char *flow);

#ifdef __cplusplus
}
#endif

#endif
