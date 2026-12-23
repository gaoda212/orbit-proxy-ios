//! 统一 C FFI：所有新协议共用一套连接事件模型（与 tun2socks
//! 的回调模式一致），不为每协议设计一套回调签名。
//!
//! 模型：
//! - `sc_proto_create(ctx, on_event)` 建 Manager（内含唯一
//!   tokio runtime）；事件回调在 runtime 线程触发，Swift 侧只
//!   拷贝数据/登记状态，绝不重入 FFI。
//! - 连接以调用方分配的 conn_id (u64) 注册：
//!   `sc_proto_connect_tcp` / `sc_proto_open_udp` 发起，
//!   `sc_proto_send` / `sc_proto_send_udp` 发送，
//!   `sc_proto_close_write` 半关闭，`sc_proto_cancel` 取消。
//! - 事件类型：1=Connected 2=Data 3=UdpData 4=Closed
//!   5=Error（data 为 UTF-8 消息）6=Writable（背压解除）
//!   7=Inbound（accept-incoming 入站，data 为
//!   8=Notice（引擎状态 JSON，conn_id=0）
//!   "dst:port" UTF-8，IPv6 目的带方括号）。
//! - Vision 编解码是同步变换，单独句柄：
//!   `sc_vision_create/encode/decode/finish/destroy`，输出经
//!   ScBuffer 返回，调用方用 `sc_buffer_free` 释放。
//! - 返回值：0 成功；负数错误（-1 参数无效，-2 发送队列满
//!   背压，-3 会话不存在）。错误详情经 `sc_proto_last_error`
//!   取（线程局部）。
//! - 所有入口 catch_unwind，panic 不穿越 C ABI。

use std::cell::RefCell;
use std::ffi::{c_char, c_void, CStr};
use std::sync::Arc;

use crate::quic_client::{Event, Manager};
use crate::vision::{VisionDecoder, VisionEncoder};

pub const SC_EVENT_CONNECTED: i32 = 1;
pub const SC_EVENT_DATA: i32 = 2;
pub const SC_EVENT_UDP_DATA: i32 = 3;
pub const SC_EVENT_CLOSED: i32 = 4;
pub const SC_EVENT_ERROR: i32 = 5;
pub const SC_EVENT_WRITABLE: i32 = 6;
pub const SC_EVENT_INBOUND: i32 = 7;
pub const SC_EVENT_NOTICE: i32 = 8;

pub type ScEventCallback = extern "C" fn(
    ctx: *mut c_void,
    conn_id: u64,
    event_type: i32,
    data: *const u8,
    len: usize,
);

#[repr(C)]
pub struct ScBuffer {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

fn set_last_error(msg: String) {
    LAST_ERROR.with(|e| *e.borrow_mut() = msg);
}

fn guard<T>(default: T, body: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(v) => v,
        Err(_) => {
            set_last_error("Rust 内部 panic（已拦截）".into());
            default
        }
    }
}

unsafe fn read_str(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok().map(|s| s.to_string())
}

unsafe fn read_bytes(ptr: *const u8, len: usize) -> Vec<u8> {
    if ptr.is_null() || len == 0 {
        return Vec::new();
    }
    std::slice::from_raw_parts(ptr, len).to_vec()
}

fn buffer_from_vec(mut v: Vec<u8>) -> ScBuffer {
    if v.is_empty() {
        return ScBuffer {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
    }
    let buf = ScBuffer {
        ptr: v.as_mut_ptr(),
        len: v.len(),
        cap: v.capacity(),
    };
    std::mem::forget(v);
    buf
}

/// ABI 版本（Swift 侧校验静态库与头文件匹配）。
#[no_mangle]
pub extern "C" fn sc_proto_abi_version() -> u32 {
    1
}

/// 最近一次 FFI 错误（线程局部，UTF-8；指针在下次调用前有效）。
#[no_mangle]
pub extern "C" fn sc_proto_last_error() -> *const c_char {
    LAST_ERROR.with(|e| {
        let borrowed = e.borrow();
        // 借用期间返回指针不安全：改用泄漏式缓存——每次调用
        // 复制到静态缓冲。简单起见用 thread_local CString。
        thread_local! {
            static CACHED: RefCell<Option<std::ffi::CString>> =
                const { RefCell::new(None) };
        }
        CACHED.with(|c| {
            let mut slot = c.borrow_mut();
            *slot = std::ffi::CString::new(borrowed.as_str()).ok();
            match slot.as_ref() {
                Some(s) => s.as_ptr(),
                None => c"".as_ptr(),
            }
        })
    })
}

#[no_mangle]
pub extern "C" fn sc_buffer_free(buf: ScBuffer) {
    guard((), || {
        if !buf.ptr.is_null() && buf.cap > 0 {
            unsafe {
                drop(Vec::from_raw_parts(buf.ptr, buf.len, buf.cap));
            }
        }
    });
}

// MARK: - Manager

#[no_mangle]
pub extern "C" fn sc_proto_create(
    ctx: *mut c_void,
    on_event: ScEventCallback,
) -> *mut c_void {
    guard(std::ptr::null_mut(), || {
        // ctx 指针以 usize 传递进闭包（Swift 保证 Manager 存活
        // 期间 ctx 有效，destroy 后不再回调）。
        let ctx_addr = ctx as usize;
        let sink = Arc::new(move |conn_id: u64, event: Event| {
            let (kind, data): (i32, bytes::Bytes) = match event {
                Event::Connected => (SC_EVENT_CONNECTED, bytes::Bytes::new()),
                Event::Data(d) => (SC_EVENT_DATA, d),
                Event::UdpData(d) => (SC_EVENT_UDP_DATA, d),
                Event::Closed => (SC_EVENT_CLOSED, bytes::Bytes::new()),
                Event::Error(m) => {
                    (SC_EVENT_ERROR, bytes::Bytes::from(m.into_bytes()))
                }
                Event::Writable => (SC_EVENT_WRITABLE, bytes::Bytes::new()),
                Event::Notice(m) => {
                    (SC_EVENT_NOTICE, bytes::Bytes::from(m.into_bytes()))
                }
                Event::Inbound { dst, port } => {
                    let text = if dst.contains(':') {
                        format!("[{dst}]:{port}")
                    } else {
                        format!("{dst}:{port}")
                    };
                    (SC_EVENT_INBOUND,
                     bytes::Bytes::from(text.into_bytes()))
                }
            };
            on_event(
                ctx_addr as *mut c_void,
                conn_id,
                kind,
                if data.is_empty() {
                    std::ptr::null()
                } else {
                    data.as_ptr()
                },
                data.len(),
            );
        });
        match Manager::new(sink) {
            Ok(manager) => Box::into_raw(Box::new(manager)) as *mut c_void,
            Err(e) => {
                set_last_error(format!("创建协议 Manager 失败：{e}"));
                std::ptr::null_mut()
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn sc_proto_destroy(handle: *mut c_void) {
    guard((), || {
        if !handle.is_null() {
            unsafe {
                drop(Box::from_raw(handle as *mut Manager));
            }
        }
    });
}

unsafe fn manager<'a>(handle: *mut c_void) -> Option<&'a Manager> {
    if handle.is_null() {
        set_last_error("Manager 句柄为空".into());
        None
    } else {
        Some(&*(handle as *const Manager))
    }
}

#[no_mangle]
pub extern "C" fn sc_proto_connect_tcp(
    handle: *mut c_void,
    conn_id: u64,
    cfg_json: *const c_char,
    target_host: *const c_char,
    target_port: u16,
) -> i32 {
    guard(-1, || unsafe {
        let Some(mgr) = manager(handle) else { return -1 };
        let (Some(cfg), Some(host)) = (read_str(cfg_json), read_str(target_host))
        else {
            set_last_error("cfg_json/target_host 无效".into());
            return -1;
        };
        match mgr.connect_tcp(conn_id, &cfg, &host, target_port) {
            Ok(()) => 0,
            Err(e) => {
                set_last_error(e);
                -1
            }
        }
    })
}

/// WireGuard 握手探活（无 test-url 且无 DNS 时的
/// 延迟测试）：结果经 Connected/Error 事件上报。
#[no_mangle]
pub extern "C" fn sc_proto_probe_handshake(
    handle: *mut c_void,
    conn_id: u64,
    cfg_json: *const c_char,
) -> i32 {
    guard(-1, || unsafe {
        let Some(mgr) = manager(handle) else { return -1 };
        let Some(cfg) = read_str(cfg_json) else {
            set_last_error("cfg_json 无效".into());
            return -1;
        };
        match mgr.probe_handshake(conn_id, &cfg) {
            Ok(()) => 0,
            Err(e) => {
                set_last_error(e);
                -1
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn sc_proto_open_udp(
    handle: *mut c_void,
    conn_id: u64,
    cfg_json: *const c_char,
    target_host: *const c_char,
    target_port: u16,
) -> i32 {
    guard(-1, || unsafe {
        let Some(mgr) = manager(handle) else { return -1 };
        let (Some(cfg), Some(host)) = (read_str(cfg_json), read_str(target_host))
        else {
            set_last_error("cfg_json/target_host 无效".into());
            return -1;
        };
        match mgr.open_udp(conn_id, &cfg, &host, target_port) {
            Ok(()) => 0,
            Err(e) => {
                set_last_error(e);
                -1
            }
        }
    })
}

/// 返回 0=已入队，-2=队列满（背压，等 Writable），-3=会话不存在。
#[no_mangle]
pub extern "C" fn sc_proto_send(
    handle: *mut c_void,
    conn_id: u64,
    data: *const u8,
    len: usize,
) -> i32 {
    guard(-1, || unsafe {
        let Some(mgr) = manager(handle) else { return -1 };
        match mgr.send(conn_id, read_bytes(data, len)) {
            Ok(true) => 0,
            Ok(false) => -2,
            Err(e) => {
                set_last_error(e);
                -3
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn sc_proto_send_udp(
    handle: *mut c_void,
    conn_id: u64,
    data: *const u8,
    len: usize,
) -> i32 {
    guard(-1, || unsafe {
        let Some(mgr) = manager(handle) else { return -1 };
        match mgr.send_udp(conn_id, read_bytes(data, len)) {
            Ok(()) => 0,
            Err(e) => {
                set_last_error(e);
                -3
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn sc_proto_close_write(handle: *mut c_void, conn_id: u64) {
    guard((), || unsafe {
        if let Some(mgr) = manager(handle) {
            mgr.close_write(conn_id);
        }
    });
}

#[no_mangle]
pub extern "C" fn sc_proto_cancel(handle: *mut c_void, conn_id: u64) {
    guard((), || unsafe {
        if let Some(mgr) = manager(handle) {
            mgr.cancel(conn_id);
        }
    });
}

// MARK: - Vision 同步变换

pub struct VisionHandle {
    encoder: VisionEncoder,
    decoder: VisionDecoder,
}

#[no_mangle]
pub extern "C" fn sc_vision_create(uuid: *const u8) -> *mut c_void {
    guard(std::ptr::null_mut(), || unsafe {
        if uuid.is_null() {
            set_last_error("uuid 为空".into());
            return std::ptr::null_mut();
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(std::slice::from_raw_parts(uuid, 16));
        Box::into_raw(Box::new(VisionHandle {
            encoder: VisionEncoder::new(id),
            decoder: VisionDecoder::new(id),
        })) as *mut c_void
    })
}

#[no_mangle]
pub extern "C" fn sc_vision_destroy(handle: *mut c_void) {
    guard((), || {
        if !handle.is_null() {
            unsafe {
                drop(Box::from_raw(handle as *mut VisionHandle));
            }
        }
    });
}

unsafe fn vision<'a>(handle: *mut c_void) -> Option<&'a mut VisionHandle> {
    if handle.is_null() {
        set_last_error("Vision 句柄为空".into());
        None
    } else {
        Some(&mut *(handle as *mut VisionHandle))
    }
}

/// 编码一次写：返回线上字节（ScBuffer，sc_buffer_free 释放）。
#[no_mangle]
pub extern "C" fn sc_vision_encode(
    handle: *mut c_void,
    data: *const u8,
    len: usize,
) -> ScBuffer {
    guard(buffer_from_vec(Vec::new()), || unsafe {
        let Some(v) = vision(handle) else {
            return buffer_from_vec(Vec::new());
        };
        buffer_from_vec(v.encoder.encode(&read_bytes(data, len)))
    })
}

/// 半关闭收尾帧（可能为空）。
#[no_mangle]
pub extern "C" fn sc_vision_finish(handle: *mut c_void) -> ScBuffer {
    guard(buffer_from_vec(Vec::new()), || unsafe {
        let Some(v) = vision(handle) else {
            return buffer_from_vec(Vec::new());
        };
        buffer_from_vec(v.encoder.finish())
    })
}

/// 解码一块线上数据：成功返回 payload 并置 *ok=1；
/// 协议错误 *ok=0 且 last_error 有详情。
#[no_mangle]
pub extern "C" fn sc_vision_decode(
    handle: *mut c_void,
    data: *const u8,
    len: usize,
    ok: *mut i32,
) -> ScBuffer {
    guard(buffer_from_vec(Vec::new()), || unsafe {
        if !ok.is_null() {
            *ok = 0;
        }
        let Some(v) = vision(handle) else {
            return buffer_from_vec(Vec::new());
        };
        match v.decoder.feed(&read_bytes(data, len)) {
            Ok(out) => {
                if !ok.is_null() {
                    *ok = 1;
                }
                buffer_from_vec(out)
            }
            Err(e) => {
                set_last_error(e.to_string());
                buffer_from_vec(Vec::new())
            }
        }
    })
}

/// VLESS addon 编码（flow 字符串 -> protobuf addon 字节）。
#[no_mangle]
pub extern "C" fn sc_vless_addon(flow: *const c_char) -> ScBuffer {
    guard(buffer_from_vec(Vec::new()), || unsafe {
        let Some(flow) = read_str(flow) else {
            return buffer_from_vec(Vec::new());
        };
        buffer_from_vec(crate::vision::encode_addon(&flow))
    })
}

/// DNS-over-QUIC 同步查询（Swift 后台队列调用）。
/// 返回 0 成功并写 out/out_len；负数失败。
#[no_mangle]
pub extern "C" fn orbit_doq_query(
    host: *const std::ffi::c_char,
    port: u16,
    query: *const u8,
    query_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let result = std::panic::catch_unwind(|| {
        if host.is_null() || query.is_null() || out.is_null() || out_len.is_null() {
            return -1;
        }
        let host = unsafe { std::ffi::CStr::from_ptr(host) }
            .to_str()
            .unwrap_or("");
        if host.is_empty() || query_len == 0 || query_len > 65535 {
            return -2;
        }
        let query = unsafe { std::slice::from_raw_parts(query, query_len) };
        match crate::doq::query(host, port, query) {
            Ok(response) => {
                if response.len() > out_cap {
                    return -3;
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        response.as_ptr(), out, response.len());
                    *out_len = response.len();
                }
                0
            }
            Err(_) => -4,
        }
    });
    result.unwrap_or(-99)
}

/// DNS-over-HTTP/3 同步查询（Swift 后台队列调用）。
/// path 为空时用 /dns-query。返回 0 成功并写 out/out_len；
/// 负数失败。
#[no_mangle]
pub extern "C" fn orbit_doh3_query(
    host: *const std::ffi::c_char,
    port: u16,
    path: *const std::ffi::c_char,
    query: *const u8,
    query_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let result = std::panic::catch_unwind(|| {
        if host.is_null() || query.is_null() || out.is_null() || out_len.is_null() {
            return -1;
        }
        let host = unsafe { std::ffi::CStr::from_ptr(host) }
            .to_str()
            .unwrap_or("");
        let path = if path.is_null() {
            ""
        } else {
            unsafe { std::ffi::CStr::from_ptr(path) }
                .to_str()
                .unwrap_or("")
        };
        if host.is_empty() || query_len == 0 || query_len > 65535 {
            return -2;
        }
        let query = unsafe { std::slice::from_raw_parts(query, query_len) };
        match crate::doh3::query(host, port, path, query) {
            Ok(response) => {
                if response.len() > out_cap {
                    return -3;
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        response.as_ptr(), out, response.len());
                    *out_len = response.len();
                }
                0
            }
            Err(_) => -4,
        }
    });
    result.unwrap_or(-99)
}
