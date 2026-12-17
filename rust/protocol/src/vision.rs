//! XTLS Vision（flow=xtls-rprx-vision）padding 编解码。
//!
//! 线格式（公开规范，Xray/mihomo 互操作行为）：VLESS 请求头明文
//! （addon protobuf 带 flow 字符串），其后 payload 进入 padding 帧：
//! 首帧 `[UUID 16][cmd 1][contentLen 2 BE][paddingLen 2 BE]
//! [content][padding]`，后续帧省略 UUID。cmd：0=continue（后面还有
//! padding 帧）、1=end（本帧后转裸流）、2=direct（本帧后转裸流，
//! 发送方拟 splice 直拷；本实现只接收不发送 direct，因为 TLS 经
//! NWConnection 终结、拿不到裸 socket 做 splice）。
//!
//! 发送策略：前 8 次写走 padding（与公开实现一致的 packetsToFilter
//! 量级），第 8 次写或显式 finish 时以 cmd=end 收尾，之后裸流。
//! 小包补长 padding 掩盖内层 TLS 握手长度特征，大包只加少量随机
//! padding。单帧 content 上限 8192-21 字节（公开实现 reshape 量级），
//! 超出自动分帧。

use crate::random_bytes;

pub const CMD_CONTINUE: u8 = 0x00;
pub const CMD_END: u8 = 0x01;
pub const CMD_DIRECT: u8 = 0x02;

/// 单帧 content 上限（含 21 字节首帧头后约 8KiB）。
pub const MAX_CONTENT: usize = 8192 - 21;
/// 发送方向 padding 的写次数上限（含 end 帧所在的那次写）。
pub const MAX_PADDED_WRITES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisionError {
    /// 首帧 UUID 与本连接 UUID 不符。
    UuidMismatch,
    /// 未知 cmd。
    BadCommand(u8),
    /// padding 阶段对端 EOF 但帧未完整。
    Truncated,
}

impl std::fmt::Display for VisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VisionError::UuidMismatch => write!(f, "Vision 首帧 UUID 不符"),
            VisionError::BadCommand(c) => write!(f, "Vision 未知 padding cmd：{c}"),
            VisionError::Truncated => write!(f, "Vision padding 帧被截断"),
        }
    }
}
impl std::error::Error for VisionError {}

/// VLESS addon protobuf：field 1（flow，length-delimited）。
/// 返回 addon 字节（不含外层 addonLen）；flow 为空返回空。
pub fn encode_addon(flow: &str) -> Vec<u8> {
    if flow.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(flow.len() + 2);
    out.push(0x0A); // field 1, wire type 2
    out.push(flow.len() as u8); // flow 长度恒 < 128（xtls-rprx-vision=16）
    out.extend_from_slice(flow.as_bytes());
    out
}

/// 解析 addon protobuf 取 flow（容忍未知字段跳过）。解析失败返回 None。
pub fn decode_addon_flow(addon: &[u8]) -> Option<String> {
    let mut i = 0;
    while i < addon.len() {
        let tag = addon[i];
        i += 1;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match wire {
            2 => {
                if i >= addon.len() {
                    return None;
                }
                let len = addon[i] as usize;
                i += 1;
                if i + len > addon.len() {
                    return None;
                }
                if field == 1 {
                    return String::from_utf8(addon[i..i + len].to_vec()).ok();
                }
                i += len;
            }
            0 => {
                // varint
                while i < addon.len() && addon[i] & 0x80 != 0 {
                    i += 1;
                }
                i += 1;
            }
            5 => i += 4,
            1 => i += 8,
            _ => return None,
        }
        if i > addon.len() {
            return None;
        }
    }
    None
}

/// padding 长度：小包补到约 900..1400 总长掩盖握手特征，
/// 大包加 0..255 随机。`rand` 为注入的随机源（测试可固定）。
fn padding_len(content_len: usize, rand: &mut dyn FnMut() -> u8) -> usize {
    if content_len < 900 {
        let span = 500usize;
        let r = ((rand() as usize) << 8 | rand() as usize) % span;
        900 + r - content_len
    } else {
        rand() as usize
    }
}

/// 发送方向编码器。`encode` 输入一次写的数据，输出线上字节
/// （padding 阶段为一或多帧，之后原样透传）。
pub struct VisionEncoder {
    uuid: [u8; 16],
    writes: usize,
    first_frame_sent: bool,
    finished: bool, // 已发 end 帧，后续裸流
}

impl VisionEncoder {
    pub fn new(uuid: [u8; 16]) -> Self {
        Self {
            uuid,
            writes: 0,
            first_frame_sent: false,
            finished: false,
        }
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    pub fn encode(&mut self, data: &[u8]) -> Vec<u8> {
        let mut rand = || random_bytes(1)[0];
        self.encode_with(data, &mut rand, &mut |n| random_bytes(n))
    }

    pub fn encode_with(
        &mut self,
        data: &[u8],
        rand: &mut dyn FnMut() -> u8,
        pad_bytes: &mut dyn FnMut(usize) -> Vec<u8>,
    ) -> Vec<u8> {
        if self.finished {
            return data.to_vec();
        }
        if data.is_empty() {
            return Vec::new();
        }
        self.writes += 1;
        let last_write = self.writes >= MAX_PADDED_WRITES;
        let mut out = Vec::new();
        let chunks: Vec<&[u8]> = data.chunks(MAX_CONTENT).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let is_last_chunk = idx + 1 == chunks.len();
            let cmd = if last_write && is_last_chunk {
                CMD_END
            } else {
                CMD_CONTINUE
            };
            if !self.first_frame_sent {
                out.extend_from_slice(&self.uuid);
                self.first_frame_sent = true;
            }
            let pad = padding_len(chunk.len(), rand);
            out.push(cmd);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(&(pad as u16).to_be_bytes());
            out.extend_from_slice(chunk);
            out.extend_from_slice(&pad_bytes(pad));
        }
        if last_write {
            self.finished = true;
        }
        out
    }

    /// 半关闭前收尾：仍在 padding 阶段时发一个空 content 的 end 帧，
    /// 让对端 unpadding 明确转裸流/EOF；已 finished 或从未发过帧
    /// （无 payload）返回空。
    pub fn finish(&mut self) -> Vec<u8> {
        if self.finished || !self.first_frame_sent {
            self.finished = true;
            return Vec::new();
        }
        self.finished = true;
        let pad = 0usize;
        let mut out = Vec::with_capacity(5);
        out.push(CMD_END);
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&(pad as u16).to_be_bytes());
        out
    }
}

/// 接收方向解码器：增量喂入线上字节，输出裸 payload。
/// 容忍任意分片（帧头/content/padding 跨包）。
pub struct VisionDecoder {
    uuid: [u8; 16],
    state: DecodeState,
    /// 5 字节帧头暂存（跨 feed 分片时累积）。
    header_buf: [u8; 5],
    /// 已转裸流：之后 feed 原样输出。
    raw: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum DecodeState {
    /// 等首帧 UUID（已收 n 字节）。
    Uuid(usize),
    /// 等 5 字节帧头（已收 n 字节，缓冲在 header）。
    Header(usize),
    /// 收 content（剩余字节数，之后 cmd 决定下一步）。
    Content { remaining: usize, cmd: u8, padding: usize },
    /// 跳 padding（剩余字节数，之后 cmd 决定下一步）。
    Padding { remaining: usize, cmd: u8 },
}

impl VisionDecoder {
    pub fn new(uuid: [u8; 16]) -> Self {
        Self {
            uuid,
            state: DecodeState::Uuid(0),
            header_buf: [0; 5],
            raw: false,
        }
    }

    pub fn is_raw(&self) -> bool {
        self.raw
    }

    /// 喂入一块线上数据，返回解出的 payload（可能为空）。
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<u8>, VisionError> {
        if self.raw {
            return Ok(data.to_vec());
        }
        let mut out = Vec::new();
        let mut input = data;
        // 帧头暂存（跨 feed 时 state 记已收字节数，内容存 header_buf）。
        while !input.is_empty() {
            match self.state {
                DecodeState::Uuid(got) => {
                    let take = (16 - got).min(input.len());
                    if input[..take] != self.uuid[got..got + take] {
                        return Err(VisionError::UuidMismatch);
                    }
                    let got = got + take;
                    input = &input[take..];
                    self.state = if got == 16 {
                        self.header_buf = [0; 5];
                        DecodeState::Header(0)
                    } else {
                        DecodeState::Uuid(got)
                    };
                }
                DecodeState::Header(got) => {
                    let take = (5 - got).min(input.len());
                    self.header_buf[got..got + take].copy_from_slice(&input[..take]);
                    let got = got + take;
                    input = &input[take..];
                    if got == 5 {
                        let cmd = self.header_buf[0];
                        if cmd > CMD_DIRECT {
                            return Err(VisionError::BadCommand(cmd));
                        }
                        let content =
                            u16::from_be_bytes([self.header_buf[1], self.header_buf[2]]) as usize;
                        let padding =
                            u16::from_be_bytes([self.header_buf[3], self.header_buf[4]]) as usize;
                        self.state = DecodeState::Content {
                            remaining: content,
                            cmd,
                            padding,
                        };
                    } else {
                        self.state = DecodeState::Header(got);
                    }
                }
                DecodeState::Content {
                    remaining,
                    cmd,
                    padding,
                } => {
                    if remaining == 0 {
                        self.state = DecodeState::Padding {
                            remaining: padding,
                            cmd,
                        };
                        continue;
                    }
                    let take = remaining.min(input.len());
                    out.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    self.state = DecodeState::Content {
                        remaining: remaining - take,
                        cmd,
                        padding,
                    };
                }
                DecodeState::Padding { remaining, cmd } => {
                    if remaining == 0 {
                        if cmd == CMD_CONTINUE {
                            self.header_buf = [0; 5];
                            self.state = DecodeState::Header(0);
                        } else {
                            // end / direct：本帧后裸流，剩余输入原样输出。
                            self.raw = true;
                            out.extend_from_slice(input);
                            input = &[];
                        }
                        continue;
                    }
                    let take = remaining.min(input.len());
                    input = &input[take..];
                    self.state = DecodeState::Padding {
                        remaining: remaining - take,
                        cmd,
                    };
                }
            }
        }
        // 输入恰好耗尽在 content/padding 边界时推进状态，
        // 使 is_raw / 后续 feed 语义正确（尤其 end 帧刚好收完）。
        loop {
            match self.state {
                DecodeState::Content {
                    remaining: 0,
                    cmd,
                    padding,
                } => {
                    self.state = DecodeState::Padding {
                        remaining: padding,
                        cmd,
                    };
                }
                DecodeState::Padding { remaining: 0, cmd } if !self.raw => {
                    if cmd == CMD_CONTINUE {
                        self.header_buf = [0; 5];
                        self.state = DecodeState::Header(0);
                    } else {
                        self.raw = true;
                    }
                    break;
                }
                _ => break,
            }
        }
        Ok(out)
    }

    /// 对端 EOF 时校验：padding 阶段帧未完整则 Truncated；
    /// 尚未收到任何字节（Uuid(0)）视为正常空关闭。
    pub fn finish_eof(&self) -> Result<(), VisionError> {
        if self.raw {
            return Ok(());
        }
        match self.state {
            DecodeState::Uuid(0) => Ok(()),
            DecodeState::Header(0) => Ok(()), // 帧间边界关闭
            _ => Err(VisionError::Truncated),
        }
    }
}
