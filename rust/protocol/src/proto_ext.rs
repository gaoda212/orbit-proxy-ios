//! 协议扩展补齐（clean-room，依据公开规范）：
//! - gRPC gun/multiMode（Tun/TunMulti、自定义 serviceName 路径）
//!   与 gzip 消息压缩（Xray 公开文档语义 + RFC 1952/1951）；
//! - VMess alterId!=0 旧版 MD5 认证（V2Fly 公开协议文档：
//!   HMAC-MD5 时间戳认证 + AES-128-CFB 指令段、alter ID 派生、
//!   MD5 模式响应头派生）；
//! - Shadowsocks 2022 多用户 iPSK（SIP023 identity headers，
//!   TCP/UDP 两式）；
//! - ss v2ray-plugin websocket 模式参数解析与 WS 帧编解码
//!   （SIP003 插件公开选项语义；mux>1 多路复用池，
//!   mode=quic 明确报错）；
//! - simple-obfs UDP：SIP003 插件为 TCP 隧道，obfs 无 UDP
//!   线格式规范，UDP 走插件时明确报错（见 obfs_udp_error）。
//!
//! 基础原语（MD5/AES 块/BLAKE3/DEFLATE）自研实现，避免为
//! 小功能引入新依赖进 iOS 静态库；均有公开向量测试。

// MARK: - MD5（RFC 1321）

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a,
    0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340,
    0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8,
    0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
    0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92,
    0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = f
                .wrapping_add(a)
                .wrapping_add(MD5_K[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(MD5_S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

pub fn hmac_md5(key: &[u8], msg: &[u8]) -> [u8; 16] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..16].copy_from_slice(&md5(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(msg);
    let inner_hash = md5(&inner);
    let mut outer: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&inner_hash);
    md5(&outer)
}

// MARK: - AES 块密码（FIPS-197，128/192/256）+ CFB128

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    // a^254
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u16;
    while exp > 0 {
        if exp & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

fn sbox_byte(x: u8) -> u8 {
    let inv = gf_inv(x);
    let mut s = inv;
    for i in 1..5 {
        s ^= inv.rotate_left(i);
    }
    s ^ 0x63
}

fn inv_sbox_byte(x: u8) -> u8 {
    // 逆仿射变换后取逆元。
    let y = x.rotate_left(1) ^ x.rotate_left(3) ^ x.rotate_left(6) ^ 0x05;
    gf_inv(y)
}

struct AesKey {
    round_keys: Vec<[u8; 16]>,
}

impl AesKey {
    fn new(key: &[u8]) -> Result<Self, String> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            other => return Err(format!("AES 密钥长度无效：{other}")),
        };
        let nr = nk + 6;
        let mut w: Vec<[u8; 4]> = Vec::with_capacity(4 * (nr + 1));
        for i in 0..nk {
            w.push([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        let mut rcon = 1u8;
        for i in nk..4 * (nr + 1) {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = [
                    sbox_byte(temp[1]) ^ rcon,
                    sbox_byte(temp[2]),
                    sbox_byte(temp[3]),
                    sbox_byte(temp[0]),
                ];
                rcon = gf_mul(rcon, 2);
            } else if nk > 6 && i % nk == 4 {
                temp = [
                    sbox_byte(temp[0]),
                    sbox_byte(temp[1]),
                    sbox_byte(temp[2]),
                    sbox_byte(temp[3]),
                ];
            }
            let prev = w[i - nk];
            w.push([
                prev[0] ^ temp[0],
                prev[1] ^ temp[1],
                prev[2] ^ temp[2],
                prev[3] ^ temp[3],
            ]);
        }
        let round_keys = (0..=nr)
            .map(|r| {
                let mut rk = [0u8; 16];
                for c in 0..4 {
                    rk[c * 4..c * 4 + 4].copy_from_slice(&w[r * 4 + c]);
                }
                rk
            })
            .collect();
        Ok(Self { round_keys })
    }

    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let nr = self.round_keys.len() - 1;
        let mut s = *block;
        add_round_key(&mut s, &self.round_keys[0]);
        for round in 1..nr {
            sub_bytes(&mut s, false);
            shift_rows(&mut s, false);
            mix_columns(&mut s, false);
            add_round_key(&mut s, &self.round_keys[round]);
        }
        sub_bytes(&mut s, false);
        shift_rows(&mut s, false);
        add_round_key(&mut s, &self.round_keys[nr]);
        s
    }

    fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let nr = self.round_keys.len() - 1;
        let mut s = *block;
        add_round_key(&mut s, &self.round_keys[nr]);
        for round in (1..nr).rev() {
            shift_rows(&mut s, true);
            sub_bytes(&mut s, true);
            add_round_key(&mut s, &self.round_keys[round]);
            mix_columns(&mut s, true);
        }
        shift_rows(&mut s, true);
        sub_bytes(&mut s, true);
        add_round_key(&mut s, &self.round_keys[0]);
        s
    }
}

fn add_round_key(s: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
}

fn sub_bytes(s: &mut [u8; 16], inverse: bool) {
    for b in s.iter_mut() {
        *b = if inverse { inv_sbox_byte(*b) } else { sbox_byte(*b) };
    }
}

/// state 按列优先：s[col*4+row]。
fn shift_rows(s: &mut [u8; 16], inverse: bool) {
    let old = *s;
    for row in 0..4 {
        for col in 0..4 {
            let src_col = if inverse {
                (col + 4 - row) % 4
            } else {
                (col + row) % 4
            };
            s[col * 4 + row] = old[src_col * 4 + row];
        }
    }
}

fn mix_columns(s: &mut [u8; 16], inverse: bool) {
    for col in 0..4 {
        let a = [
            s[col * 4],
            s[col * 4 + 1],
            s[col * 4 + 2],
            s[col * 4 + 3],
        ];
        let out = if inverse {
            [
                gf_mul(a[0], 14) ^ gf_mul(a[1], 11) ^ gf_mul(a[2], 13) ^ gf_mul(a[3], 9),
                gf_mul(a[0], 9) ^ gf_mul(a[1], 14) ^ gf_mul(a[2], 11) ^ gf_mul(a[3], 13),
                gf_mul(a[0], 13) ^ gf_mul(a[1], 9) ^ gf_mul(a[2], 14) ^ gf_mul(a[3], 11),
                gf_mul(a[0], 11) ^ gf_mul(a[1], 13) ^ gf_mul(a[2], 9) ^ gf_mul(a[3], 14),
            ]
        } else {
            [
                gf_mul(a[0], 2) ^ gf_mul(a[1], 3) ^ a[2] ^ a[3],
                a[0] ^ gf_mul(a[1], 2) ^ gf_mul(a[2], 3) ^ a[3],
                a[0] ^ a[1] ^ gf_mul(a[2], 2) ^ gf_mul(a[3], 3),
                gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ gf_mul(a[3], 2),
            ]
        };
        s[col * 4..col * 4 + 4].copy_from_slice(&out);
    }
}

pub fn aes_encrypt_block(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], String> {
    Ok(AesKey::new(key)?.encrypt_block(block))
}

pub fn aes_decrypt_block(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], String> {
    Ok(AesKey::new(key)?.decrypt_block(block))
}

/// AES-CFB128 流（VMess 旧版指令段/响应头）。encrypt/decrypt
/// 共用同一状态推进规则（反馈密文）。
pub struct AesCfb128 {
    key: AesKey,
    feedback: [u8; 16],
    keystream: [u8; 16],
    pos: usize,
}

impl AesCfb128 {
    pub fn new(key: &[u8], iv: &[u8; 16]) -> Result<Self, String> {
        Ok(Self {
            key: AesKey::new(key)?,
            feedback: *iv,
            keystream: [0u8; 16],
            pos: 16,
        })
    }

    pub fn encrypt(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &byte in data {
            if self.pos == 16 {
                self.keystream = self.key.encrypt_block(&self.feedback);
                self.pos = 0;
            }
            let cipher = byte ^ self.keystream[self.pos];
            self.feedback[self.pos] = cipher;
            self.pos += 1;
            out.push(cipher);
        }
        out
    }

    pub fn decrypt(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &byte in data {
            if self.pos == 16 {
                self.keystream = self.key.encrypt_block(&self.feedback);
                self.pos = 0;
            }
            let plain = byte ^ self.keystream[self.pos];
            self.feedback[self.pos] = byte;
            self.pos += 1;
            out.push(plain);
        }
        out
    }
}

// MARK: - BLAKE3（公开规范：hash / derive_key）

const BLAKE3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const BLAKE3_MSG_PERM: [usize; 16] =
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_CHUNK_START: u32 = 1 << 0;
const B3_CHUNK_END: u32 = 1 << 1;
const B3_PARENT: u32 = 1 << 2;
const B3_ROOT: u32 = 1 << 3;
const B3_KEYED: u32 = 1 << 4;
const B3_DERIVE_CTX: u32 = 1 << 5;
const B3_DERIVE_MAT: u32 = 1 << 6;

fn b3_g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(mx);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(my);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

fn b3_compress(
    cv: &[u32; 8],
    block: &[u8; 64],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes([
            block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3],
        ]);
    }
    let mut s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        BLAKE3_IV[0], BLAKE3_IV[1], BLAKE3_IV[2], BLAKE3_IV[3],
        counter as u32, (counter >> 32) as u32, block_len, flags,
    ];
    for round in 0..7 {
        b3_g(&mut s, 0, 4, 8, 12, m[0], m[1]);
        b3_g(&mut s, 1, 5, 9, 13, m[2], m[3]);
        b3_g(&mut s, 2, 6, 10, 14, m[4], m[5]);
        b3_g(&mut s, 3, 7, 11, 15, m[6], m[7]);
        b3_g(&mut s, 0, 5, 10, 15, m[8], m[9]);
        b3_g(&mut s, 1, 6, 11, 12, m[10], m[11]);
        b3_g(&mut s, 2, 7, 8, 13, m[12], m[13]);
        b3_g(&mut s, 3, 4, 9, 14, m[14], m[15]);
        if round < 6 {
            let mut permuted = [0u32; 16];
            for i in 0..16 {
                permuted[i] = m[BLAKE3_MSG_PERM[i]];
            }
            m = permuted;
        }
    }
    let mut out = [0u32; 16];
    for i in 0..8 {
        out[i] = s[i] ^ s[i + 8];
        out[i + 8] = s[i + 8] ^ cv[i];
    }
    out
}

#[derive(Clone)]
struct B3Output {
    cv: [u32; 8],
    block: [u8; 64],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl B3Output {
    fn chaining_value(&self) -> [u32; 8] {
        let words = b3_compress(&self.cv, &self.block, self.counter, self.block_len, self.flags);
        let mut cv = [0u32; 8];
        cv.copy_from_slice(&words[..8]);
        cv
    }
    fn root_bytes(&self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut counter = 0u64;
        while out.len() < len {
            let words = b3_compress(
                &self.cv,
                &self.block,
                counter,
                self.block_len,
                self.flags | B3_ROOT,
            );
            for word in words {
                out.extend_from_slice(&word.to_le_bytes());
            }
            counter += 1;
        }
        out.truncate(len);
        out
    }
}

fn b3_chunk_output(
    chunk: &[u8],
    counter: u64,
    key: &[u32; 8],
    flags: u32,
) -> B3Output {
    let mut cv = *key;
    let blocks = chunk.len().div_ceil(64).max(1);
    let mut output = None;
    for i in 0..blocks {
        let start = i * 64;
        let end = (start + 64).min(chunk.len());
        let slice = if start < chunk.len() { &chunk[start..end] } else { &[] };
        let mut block = [0u8; 64];
        block[..slice.len()].copy_from_slice(slice);
        let mut block_flags = flags;
        if i == 0 {
            block_flags |= B3_CHUNK_START;
        }
        if i == blocks - 1 {
            block_flags |= B3_CHUNK_END;
            output = Some(B3Output {
                cv,
                block,
                counter,
                block_len: slice.len() as u32,
                flags: block_flags,
            });
        } else {
            let words = b3_compress(&cv, &block, counter, 64, block_flags);
            cv.copy_from_slice(&words[..8]);
        }
    }
    output.expect("chunk output")
}

fn b3_parent_output(
    left_cv: [u32; 8],
    right_cv: [u32; 8],
    key: &[u32; 8],
    flags: u32,
) -> B3Output {
    let mut block = [0u8; 64];
    for i in 0..8 {
        block[i * 4..i * 4 + 4].copy_from_slice(&left_cv[i].to_le_bytes());
        block[32 + i * 4..36 + i * 4].copy_from_slice(&right_cv[i].to_le_bytes());
    }
    B3Output {
        cv: *key,
        block,
        counter: 0,
        block_len: 64,
        flags: flags | B3_PARENT,
    }
}

fn b3_hash_output(input: &[u8], key: &[u32; 8], flags: u32) -> B3Output {
    // 1024 字节 chunk 树：CV 栈合并（与规范等价）。
    let chunks: Vec<&[u8]> = if input.is_empty() {
        vec![&[]]
    } else {
        input.chunks(1024).collect()
    };
    let mut stack: Vec<[u32; 8]> = Vec::new();
    let mut last_output: Option<B3Output> = None;
    for (i, chunk) in chunks.iter().enumerate() {
        let output = b3_chunk_output(chunk, i as u64, key, flags);
        if i == chunks.len() - 1 {
            last_output = Some(output);
            break;
        }
        let mut cv = output.chaining_value();
        let mut total = (i + 1) as u64;
        while total % 2 == 0 {
            let left = stack.pop().expect("cv stack");
            cv = b3_parent_output(left, cv, key, flags).chaining_value();
            total /= 2;
        }
        stack.push(cv);
    }
    let mut output = last_output.expect("last chunk");
    while let Some(left) = stack.pop() {
        output = b3_parent_output(left, output.chaining_value(), key, flags);
    }
    output
}

pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    let bytes = b3_hash_output(input, &BLAKE3_IV, 0).root_bytes(32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

pub fn blake3_derive_key(context: &str, key_material: &[u8], out_len: usize) -> Vec<u8> {
    let ctx_bytes = b3_hash_output(context.as_bytes(), &BLAKE3_IV, B3_DERIVE_CTX)
        .root_bytes(32);
    let mut ctx_key = [0u32; 8];
    for i in 0..8 {
        ctx_key[i] = u32::from_le_bytes([
            ctx_bytes[i * 4], ctx_bytes[i * 4 + 1],
            ctx_bytes[i * 4 + 2], ctx_bytes[i * 4 + 3],
        ]);
    }
    b3_hash_output(key_material, &ctx_key, B3_DERIVE_MAT).root_bytes(out_len)
}

#[allow(dead_code)]
fn blake3_keyed(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut key_words = [0u32; 8];
    for i in 0..8 {
        key_words[i] = u32::from_le_bytes([
            key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3],
        ]);
    }
    let bytes = b3_hash_output(input, &key_words, B3_KEYED).root_bytes(32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

// MARK: - gzip（RFC 1952）+ DEFLATE（RFC 1951）

pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// gzip 压缩：DEFLATE stored block（合法 gzip，压缩率低但
/// 互操作；gRPC 压缩是可选协商，接收端解压才是关键路径）。
pub fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    if data.is_empty() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    for (i, chunk) in data.chunks(65535).enumerate() {
        let last = (i + 1) * 65535 >= data.len();
        out.push(if last { 1 } else { 0 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&crc32_ieee(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize, // bit position
}

impl<'a> BitReader<'a> {
    fn bits(&mut self, n: usize) -> Result<u32, String> {
        let mut value = 0u32;
        for i in 0..n {
            let byte = *self
                .data
                .get(self.pos / 8)
                .ok_or("deflate 数据截断")?;
            let bit = (byte >> (self.pos % 8)) & 1;
            value |= (bit as u32) << i;
            self.pos += 1;
        }
        Ok(value)
    }
    fn align_byte(&mut self) {
        self.pos = self.pos.div_ceil(8) * 8;
    }
}

struct Huffman {
    // (code, len) -> symbol，按长度分组的规范解码表
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err("deflate Huffman 码长无效".into());
            }
            counts[len as usize] += 1;
        }
        counts[0] = 0;
        let mut offsets = [0u16; 16];
        for i in 1..16 {
            offsets[i] = offsets[i - 1] + counts[i - 1];
        }
        let total: usize = counts.iter().map(|c| *c as usize).sum();
        let mut symbols = vec![0u16; total];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[len as usize] as usize] = symbol as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader) -> Result<u16, String> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= reader.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("deflate Huffman 码无效".into())
    }
}

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51,
    59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const LENGTH_EXTRA: [usize; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4,
    5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385,
    513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385,
    24577,
];
const DIST_EXTRA: [usize; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10,
    10, 11, 11, 12, 12, 13, 13,
];

pub fn inflate(data: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    let mut reader = BitReader { data, pos: 0 };
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = reader.bits(1)?;
        let btype = reader.bits(2)?;
        match btype {
            0 => {
                reader.align_byte();
                let start = reader.pos / 8;
                if start + 4 > data.len() {
                    return Err("deflate stored 头截断".into());
                }
                let len = u16::from_le_bytes([data[start], data[start + 1]]) as usize;
                let nlen = u16::from_le_bytes([data[start + 2], data[start + 3]]);
                if len as u16 != !nlen {
                    return Err("deflate stored LEN/NLEN 不符".into());
                }
                if start + 4 + len > data.len() {
                    return Err("deflate stored 数据截断".into());
                }
                out.extend_from_slice(&data[start + 4..start + 4 + len]);
                reader.pos = (start + 4 + len) * 8;
            }
            1 | 2 => {
                let (lit, dist) = if btype == 1 {
                    let mut lit_lengths = [0u8; 288];
                    for (i, l) in lit_lengths.iter_mut().enumerate() {
                        *l = match i {
                            0..=143 => 8,
                            144..=255 => 9,
                            256..=279 => 7,
                            _ => 8,
                        };
                    }
                    (Huffman::new(&lit_lengths)?, Huffman::new(&[5u8; 30])?)
                } else {
                    let hlit = reader.bits(5)? as usize + 257;
                    let hdist = reader.bits(5)? as usize + 1;
                    let hclen = reader.bits(4)? as usize + 4;
                    const ORDER: [usize; 19] = [
                        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13,
                        2, 14, 1, 15,
                    ];
                    let mut code_lengths = [0u8; 19];
                    for i in 0..hclen {
                        code_lengths[ORDER[i]] = reader.bits(3)? as u8;
                    }
                    let code_huff = Huffman::new(&code_lengths)?;
                    let total = hlit + hdist;
                    let mut lengths = vec![0u8; total];
                    let mut i = 0;
                    while i < total {
                        let symbol = code_huff.decode(&mut reader)?;
                        match symbol {
                            0..=15 => {
                                lengths[i] = symbol as u8;
                                i += 1;
                            }
                            16 => {
                                if i == 0 {
                                    return Err("deflate 重复码无前值".into());
                                }
                                let prev = lengths[i - 1];
                                let repeat = 3 + reader.bits(2)? as usize;
                                if i + repeat > total {
                                    return Err("deflate 码长溢出".into());
                                }
                                for _ in 0..repeat {
                                    lengths[i] = prev;
                                    i += 1;
                                }
                            }
                            17 => {
                                let repeat = 3 + reader.bits(3)? as usize;
                                if i + repeat > total {
                                    return Err("deflate 码长溢出".into());
                                }
                                i += repeat;
                            }
                            18 => {
                                let repeat = 11 + reader.bits(7)? as usize;
                                if i + repeat > total {
                                    return Err("deflate 码长溢出".into());
                                }
                                i += repeat;
                            }
                            _ => return Err("deflate 码长符号无效".into()),
                        }
                    }
                    (
                        Huffman::new(&lengths[..hlit])?,
                        Huffman::new(&lengths[hlit..])?,
                    )
                };
                loop {
                    let symbol = lit.decode(&mut reader)?;
                    match symbol {
                        0..=255 => out.push(symbol as u8),
                        256 => break,
                        257..=285 => {
                            let idx = (symbol - 257) as usize;
                            if idx >= 29 {
                                return Err("deflate 长度符号无效".into());
                            }
                            let length = LENGTH_BASE[idx]
                                + reader.bits(LENGTH_EXTRA[idx])? as usize;
                            let dist_symbol = dist.decode(&mut reader)? as usize;
                            if dist_symbol >= 30 {
                                return Err("deflate 距离符号无效".into());
                            }
                            let distance = DIST_BASE[dist_symbol]
                                + reader.bits(DIST_EXTRA[dist_symbol])? as usize;
                            if distance > out.len() {
                                return Err("deflate 距离超出已输出".into());
                            }
                            let start = out.len() - distance;
                            for j in 0..length {
                                let byte = out[start + j];
                                out.push(byte);
                            }
                        }
                        _ => return Err("deflate 符号无效".into()),
                    }
                    if out.len() > max_out {
                        return Err("解压输出过大".into());
                    }
                }
            }
            _ => return Err("deflate BTYPE=3 保留值".into()),
        }
        if out.len() > max_out {
            return Err("解压输出过大".into());
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

pub fn gzip_decompress(data: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err("gzip 头无效".into());
    }
    let flg = data[3];
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        if pos + 2 > data.len() {
            return Err("gzip FEXTRA 截断".into());
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    if flg & 0x08 != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flg & 0x10 != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flg & 0x02 != 0 {
        pos += 2;
    }
    if pos + 8 > data.len() {
        return Err("gzip 数据截断".into());
    }
    let trailer = &data[data.len() - 8..];
    let expect_crc = u32::from_le_bytes(trailer[0..4].try_into().unwrap());
    let expect_len = u32::from_le_bytes(trailer[4..8].try_into().unwrap());
    let out = inflate(&data[pos..data.len() - 8], max_out)?;
    if crc32_ieee(&out) != expect_crc || out.len() as u32 != expect_len {
        return Err("gzip CRC/长度校验失败".into());
    }
    Ok(out)
}

// MARK: - gRPC gun / multiMode

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcMode {
    Gun,
    Multi,
}

impl GrpcMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "gun" => Ok(Self::Gun),
            "multi" | "multimode" | "multi-mode" => Ok(Self::Multi),
            other => Err(format!(
                "gRPC mode={other} 未实现（支持 gun/multi）"
            )),
        }
    }
}

/// 解析 gRPC :path。语义（Xray 公开文档）：
/// - 普通 serviceName `mygrpc` -> gun `/mygrpc/Tun`、
///   multi `/mygrpc/TunMulti`；空 -> GunService；
/// - 自定义路径 `/my/path/tun|tunmulti`：gun 取 `|` 前段、
///   multi 取后段；无 `|` 时两模式同路径；
/// - 普通名含 `/` 视为路径前缀，拼 `/Tun|TunMulti`。
pub fn grpc_path(service_name: &str, mode: GrpcMode) -> Result<String, String> {
    let name = service_name.trim();
    if name.contains(' ') || name.contains('?') || name.contains('#') {
        return Err(format!("gRPC serviceName 非法：{name}"));
    }
    if let Some(custom) = name.strip_prefix('/') {
        if custom.is_empty() {
            return Err("gRPC serviceName 自定义路径为空".into());
        }
        if let Some((gun, multi)) = custom.rsplit_once('|') {
            // 形如 my/path/tun|tunmulti：multi 段只替换最后一段。
            let chosen = match mode {
                GrpcMode::Gun => gun.to_string(),
                GrpcMode::Multi => match gun.rsplit_once('/') {
                    Some((prefix, _)) => format!("{prefix}/{multi}"),
                    None => multi.to_string(),
                },
            };
            if chosen.is_empty() || chosen.ends_with('/') {
                return Err(format!("gRPC serviceName 自定义路径非法：{name}"));
            }
            return Ok(format!("/{chosen}"));
        }
        return Ok(format!("/{custom}"));
    }
    let base = if name.is_empty() { "GunService" } else { name.trim_matches('/') };
    if base.is_empty() {
        return Ok(match mode {
            GrpcMode::Gun => "/GunService/Tun".into(),
            GrpcMode::Multi => "/GunService/TunMulti".into(),
        });
    }
    Ok(match mode {
        GrpcMode::Gun => format!("/{base}/Tun"),
        GrpcMode::Multi => format!("/{base}/TunMulti"),
    })
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Hunk{bytes data = 1}（gun）/ MultiHunk{repeated bytes
/// data = 1}（multi，一条消息可带多个数据块）。
pub fn grpc_encode_hunk(mode: GrpcMode, chunks: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    match mode {
        GrpcMode::Gun => {
            // gun 一条消息恰一个 Hunk；多块先合并。
            let total: usize = chunks.iter().map(|c| c.len()).sum();
            out.push(0x0a);
            write_varint(&mut out, total as u64);
            for chunk in chunks {
                out.extend_from_slice(chunk);
            }
        }
        GrpcMode::Multi => {
            for chunk in chunks {
                out.push(0x0a);
                write_varint(&mut out, chunk.len() as u64);
                out.extend_from_slice(chunk);
            }
        }
    }
    out
}

pub fn grpc_decode_hunk(message: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < message.len() {
        let tag = message[pos];
        pos += 1;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match wire {
            2 => {
                let (len, used) = read_varint(&message[pos..])?;
                pos += used;
                let len = len as usize;
                if pos + len > message.len() {
                    return Err("gRPC Hunk 字段截断".into());
                }
                if field == 1 {
                    out.push(message[pos..pos + len].to_vec());
                }
                pos += len;
            }
            0 => {
                let (_, used) = read_varint(&message[pos..])?;
                pos += used;
            }
            1 => pos += 8,
            5 => pos += 4,
            other => return Err(format!("gRPC Hunk 未知 wire type：{other}")),
        }
        if pos > message.len() {
            return Err("gRPC Hunk 截断".into());
        }
    }
    Ok(out)
}

fn read_varint(data: &[u8]) -> Result<(u64, usize), String> {
    let mut value = 0u64;
    for i in 0..10 {
        let byte = *data.get(i).ok_or("varint 截断")?;
        value |= ((byte & 0x7f) as u64) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err("varint 过长".into())
}

/// gRPC 消息帧：1B compressed flag + 4B BE 长度 + 消息。
/// compress=true 时 gzip 压缩并置 flag=1（须先以
/// grpc-encoding: gzip / grpc-accept-encoding 协商）。
pub fn grpc_encode_message(message: &[u8], compress: bool) -> Vec<u8> {
    let (flag, payload) = if compress {
        (1u8, gzip_compress(message))
    } else {
        (0u8, message.to_vec())
    };
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(flag);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

/// 增量 gRPC 消息解码器：处理 compressed flag（gzip 解压）。
pub struct GrpcMessageDecoder {
    buf: Vec<u8>,
    pos: usize,
    pub max_message: usize,
}

impl Default for GrpcMessageDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl GrpcMessageDecoder {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            // 单消息上限 4MiB（此前 16MiB，多流并发时
            // 是扩展内存风险；gRPC 代理块远小于此）。
            max_message: 4 * 1024 * 1024,
        }
    }

    /// 返回完整消息的 Hunk 数据块列表（multi 一条消息多块）。
    pub fn feed(
        &mut self,
        data: &[u8],
    ) -> Result<Vec<Vec<u8>>, String> {
        if self.pos > 0 && self.pos * 2 >= self.buf.len() {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        if self.buf.len() - self.pos + data.len()
            > self.max_message + 5
        {
            return Err("gRPC 消息缓冲过大".into());
        }
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            let avail = &self.buf[self.pos..];
            if avail.len() < 5 {
                break;
            }
            let flag = avail[0];
            let len =
                u32::from_be_bytes(avail[1..5].try_into().unwrap())
                    as usize;
            if len > self.max_message {
                return Err(format!("gRPC 消息过大：{len}"));
            }
            if avail.len() < 5 + len {
                break;
            }
            let payload = avail[5..5 + len].to_vec();
            self.pos += 5 + len;
            let message = match flag {
                0 => payload,
                1 => gzip_decompress(&payload, self.max_message)?,
                other => {
                    return Err(format!(
                        "gRPC compressed flag 未知：{other}"
                    ))
                }
            };
            out.extend(grpc_decode_hunk(&message)?);
        }
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        Ok(out)
    }
}


// MARK: - VMess legacy（MD5 认证，alterId>0）

/// CmdKey = MD5(UUID || "c48619fe-8f02-49e0-b9e9-edf763e17e21")。
pub fn vmess_cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut material = uuid.to_vec();
    material.extend_from_slice(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    md5(&material)
}

/// alter UUID 链：next = MD5(prev ||
/// "16167dc8-16b6-4e6d-b8bb-65dd68113a81")，逐个链式派生。
pub fn vmess_alter_ids(uuid: &[u8; 16], count: u16) -> Vec<[u8; 16]> {
    let mut out = Vec::with_capacity(count as usize);
    let mut prev = *uuid;
    for _ in 0..count {
        let mut material = prev.to_vec();
        material
            .extend_from_slice(b"16167dc8-16b6-4e6d-b8bb-65dd68113a81");
        prev = md5(&material);
        out.push(prev);
    }
    out
}

fn vmess_legacy_iv(timestamp: u64) -> [u8; 16] {
    let ts = timestamp.to_be_bytes();
    let mut material = Vec::with_capacity(32);
    for _ in 0..4 {
        material.extend_from_slice(&ts);
    }
    md5(&material)
}

/// legacy 请求头：auth(16) || AES-128-CFB(instruction)，
/// auth=HMAC-MD5(alterUUID, ts_be64)，key=CmdKey(主 UUID)
/// （不是 alter UUID：2026-12-22 与真实 v2ray-core
/// 5.41.0 互通抓包核对，auth 用 alter UUID、指令段
/// key 恒为 CmdKey(主 UUID)；此前用 CmdKey(alter)
/// 被服务端以 userHash tainted 拒绝），
/// iv=MD5(ts_be64 ×4)。
pub fn vmess_legacy_request_header(
    uuid: &[u8; 16],
    alter_id: u16,
    alter_index: usize,
    timestamp: u64,
    instruction: &[u8],
) -> Result<Vec<u8>, String> {
    let alter = vmess_alter_ids(uuid, alter_id)
        .get(alter_index)
        .copied()
        .ok_or("vmess alter_index 超出 alter_id 范围")?;
    let mut out =
        hmac_md5(&alter, &timestamp.to_be_bytes()).to_vec();
    let mut cipher = AesCfb128::new(
        &vmess_cmd_key(uuid),
        &vmess_legacy_iv(timestamp),
    )?;
    out.extend_from_slice(&cipher.encrypt(instruction));
    Ok(out)
}

/// 解 legacy 请求头（服务端/测试视角）：在 primary +
/// alter 链与 ±120s 时间窗内匹配 auth，解出指令段。
pub fn vmess_legacy_open_request_header(
    uuid: &[u8; 16],
    alter_id: u16,
    now: u64,
    wire: &[u8],
    instruction_len: usize,
) -> Result<Vec<u8>, String> {
    if wire.len() < 16 + instruction_len {
        return Err("vmess legacy 请求头截断".into());
    }
    let mut candidates = vec![*uuid];
    candidates.extend(vmess_alter_ids(uuid, alter_id));
    for candidate in &candidates {
        for delta in -120i64..=120 {
            let ts = (now as i64 + delta) as u64;
            if hmac_md5(candidate, &ts.to_be_bytes()).as_slice()
                == &wire[..16]
            {
                // 指令段 key 恒为 CmdKey(主 UUID)，
                // 与 auth 命中的 alter 候选无关（见上）。
                let mut cipher = AesCfb128::new(
                    &vmess_cmd_key(uuid),
                    &vmess_legacy_iv(ts),
                )?;
                return Ok(cipher
                    .decrypt(&wire[16..16 + instruction_len]));
            }
        }
    }
    Err("vmess legacy auth 不匹配（uuid/alterId/时钟）".into())
}

/// legacy 响应 key/iv：(MD5(body_key), MD5(body_iv))。
pub fn vmess_legacy_response_key_iv(
    body_key: &[u8; 16],
    body_iv: &[u8; 16],
) -> ([u8; 16], [u8; 16]) {
    (md5(body_key), md5(body_iv))
}

pub fn vmess_legacy_seal_response_header(
    body_key: &[u8; 16],
    body_iv: &[u8; 16],
    content: &[u8],
) -> Result<Vec<u8>, String> {
    let (key, iv) = vmess_legacy_response_key_iv(body_key, body_iv);
    Ok(AesCfb128::new(&key, &iv)?.encrypt(content))
}

/// 解 legacy 响应头：content[3] 为指令长度，总长
/// 4+content[3]；不完整返回 Ok(None)。
pub fn vmess_legacy_open_response_header(
    body_key: &[u8; 16],
    body_iv: &[u8; 16],
    wire: &[u8],
) -> Result<Option<(Vec<u8>, usize)>, String> {
    if wire.len() < 4 {
        return Ok(None);
    }
    let (key, iv) = vmess_legacy_response_key_iv(body_key, body_iv);
    let head = AesCfb128::new(&key, &iv)?.decrypt(&wire[..4]);
    let total = 4 + head[3] as usize;
    if wire.len() < total {
        return Ok(None);
    }
    let content = AesCfb128::new(&key, &iv)?.decrypt(&wire[..total]);
    Ok(Some((content, total)))
}

// MARK: - SS2022 SIP023 identity headers

/// 解析 iPSK 链（冒号分隔 base64，每段 key_len 字节）。
pub fn ss2022_parse_psk_chain(
    raw: &str,
    key_len: usize,
) -> Result<Vec<Vec<u8>>, String> {
    let mut chain = Vec::new();
    for part in raw.split(':') {
        let key = crate::snell::base64_decode(part.trim())
            .ok_or("ss2022 PSK 不是合法 base64")?;
        if key.len() != key_len {
            return Err(format!(
                "ss2022 PSK 长度应为 {key_len} 字节，实际 {}",
                key.len()
            ));
        }
        chain.push(key);
    }
    if chain.is_empty() {
        return Err("ss2022 PSK 为空".into());
    }
    Ok(chain)
}

pub fn ss2022_tcp_identity_headers(
    chain: &[Vec<u8>],
    salt: &[u8],
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for i in 0..chain.len().saturating_sub(1) {
        let mut material = chain[i].clone();
        material.extend_from_slice(salt);
        let subkey = blake3_derive_key(
            "shadowsocks 2022 identity subkey",
            &material,
            chain[i].len(),
        );
        let hash = blake3_hash(&chain[i + 1]);
        let mut plain = [0u8; 16];
        plain.copy_from_slice(&hash[..16]);
        out.extend_from_slice(&aes_encrypt_block(&subkey, &plain)?);
    }
    Ok(out)
}

/// 服务端/中继视角：解一层 TCP identity header 得下一层
/// PSK 哈希前 16B（查表用）。
pub fn ss2022_tcp_identity_open(
    ipsk: &[u8],
    salt: &[u8],
    header: &[u8; 16],
) -> Result<[u8; 16], String> {
    let mut material = ipsk.to_vec();
    material.extend_from_slice(salt);
    let subkey = blake3_derive_key(
        "shadowsocks 2022 identity subkey",
        &material,
        ipsk.len(),
    );
    aes_decrypt_block(&subkey, header)
}

pub fn ss2022_udp_identity_headers(
    chain: &[Vec<u8>],
    separate_plain: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for i in 0..chain.len().saturating_sub(1) {
        let hash = blake3_hash(&chain[i + 1]);
        let mut plain = [0u8; 16];
        for j in 0..16 {
            plain[j] = hash[j] ^ separate_plain[j];
        }
        out.extend_from_slice(&aes_encrypt_block(&chain[i], &plain)?);
    }
    Ok(out)
}

// MARK: - ss v2ray-plugin（websocket 模式）

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2rayPluginOptions {
    pub host: String,
    pub path: String,
    pub tls: bool,
    /// mux 会话上限：0/1 单会话，>1 多路复用池容量。
    pub mux: usize,
}

/// 解析 SIP003 plugin-opts（`tls;host=x;path=/y;mux=0`，
/// `\;`/`\=`/`\\` 转义）。mode 仅 websocket；quic 明确报错。
/// mux=0/1 单会话 Mux.Cool，mux>1 多条连接共享一条
/// WS（shadowsocks::MuxPool 多 session 分发）。
pub fn parse_v2ray_plugin_opts(
    raw: &str,
) -> Result<V2rayPluginOptions, String> {
    let mut opts = V2rayPluginOptions {
        host: String::new(),
        path: "/".into(),
        tls: false,
        mux: 1,
    };
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            ';' => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    if !current.is_empty() {
        parts.push(current);
    }
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (key, value) = match part.split_once('=') {
            Some((k, v)) => {
                (k.trim().to_ascii_lowercase(), v.trim().to_string())
            }
            None => (part.to_ascii_lowercase(), String::new()),
        };
        match key.as_str() {
            "tls" => opts.tls = value.is_empty() || value != "false",
            "host" => opts.host = value,
            "path" => {
                if !value.starts_with('/') {
                    return Err(format!(
                        "v2ray-plugin path 应以 / 开头：{value}"
                    ));
                }
                opts.path = value;
            }
            "mode" => {
                if !value.eq_ignore_ascii_case("websocket") {
                    return Err(format!(
                        "v2ray-plugin mode={value} 未实现（仅 websocket）"
                    ));
                }
            }
            "mux" => {
                let n: usize = value.parse().map_err(|_| {
                    format!("v2ray-plugin mux 值无效：{value}")
                })?;
                if n > 256 {
                    return Err(format!(
                        "v2ray-plugin mux={n} 过大（上限 256）"
                    ));
                }
                opts.mux = n;
            }
            "loglevel" | "server" | "fast-open" => {}
            other => {
                return Err(format!("v2ray-plugin 选项 {other} 未实现"));
            }
        }
    }
    Ok(opts)
}

/// WebSocket 客户端握手请求（RFC 6455）。
pub fn ws_client_handshake(
    host: &str,
    path: &str,
    key_b64: &str,
) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: {key_b64}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    )
    .into_bytes()
}

/// 校验 WS 101 响应头并返回头后剩余字节偏移。
pub fn ws_validate_handshake(
    response_head: &[u8],
) -> Result<usize, String> {
    let text = String::from_utf8_lossy(response_head);
    let Some(end) = text.find("\r\n\r\n") else {
        return Err("websocket 握手响应头不完整".into());
    };
    let status_line = text.lines().next().unwrap_or("");
    if !status_line.contains(" 101") {
        return Err(format!(
            "websocket 握手被拒：{}",
            &status_line[..status_line.len().min(60)]
        ));
    }
    Ok(end + 4)
}

/// WS 客户端二进制帧（掩码，RFC 6455 §5.3）。
pub fn ws_encode_frame(payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x82);
    if payload.len() < 126 {
        out.push(0x80 | payload.len() as u8);
    } else if payload.len() <= 0xFFFF {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, byte) in payload.iter().enumerate() {
        out.push(byte ^ mask[i % 4]);
    }
    out
}

/// WS 单帧上限（与 trojan_vmess 一致）：16MiB/流在
/// 多流并发时是扩展内存风险，1MiB 足够代理帧。
const WS_MAX_FRAME: usize = 1024 * 1024;

/// WS 帧增量解码（服务端帧通常无掩码；ping 自动产出 pong
/// 待发帧，close 标记）。游标推进，不每帧 drain 搬移。
pub struct WsFrameDecoder {
    buf: Vec<u8>,
    pos: usize,
    pub closed: bool,
    pub pending_pongs: Vec<Vec<u8>>,
}

impl Default for WsFrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl WsFrameDecoder {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            closed: false,
            pending_pongs: Vec::new(),
        }
    }

    pub fn feed(
        &mut self,
        data: &[u8],
    ) -> Result<Vec<Vec<u8>>, String> {
        if self.pos > 0 && self.pos * 2 >= self.buf.len() {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        if self.buf.len() - self.pos + data.len() > WS_MAX_FRAME + 14 {
            return Err("websocket 缓冲过大".into());
        }
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            let avail = &self.buf[self.pos..];
            if avail.len() < 2 {
                break;
            }
            let opcode = avail[0] & 0x0f;
            let masked = avail[1] & 0x80 != 0;
            let mut len = (avail[1] & 0x7f) as usize;
            let mut hdr = 2usize;
            if len == 126 {
                if avail.len() < hdr + 2 {
                    break;
                }
                len =
                    u16::from_be_bytes([avail[hdr], avail[hdr + 1]])
                        as usize;
                hdr += 2;
            } else if len == 127 {
                if avail.len() < hdr + 8 {
                    break;
                }
                let value = u64::from_be_bytes(
                    avail[hdr..hdr + 8].try_into().unwrap(),
                );
                if value > WS_MAX_FRAME as u64 {
                    return Err("websocket 帧过大".into());
                }
                len = value as usize;
                hdr += 8;
            }
            if len > WS_MAX_FRAME {
                return Err("websocket 帧过大".into());
            }
            let mask = if masked {
                if avail.len() < hdr + 4 {
                    break;
                }
                let m: [u8; 4] =
                    avail[hdr..hdr + 4].try_into().unwrap();
                hdr += 4;
                Some(m)
            } else {
                None
            };
            if avail.len() < hdr + len {
                break;
            }
            let start = self.pos + hdr;
            let mut payload = self.buf[start..start + len].to_vec();
            self.pos = start + len;
            if let Some(mask) = mask {
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[i % 4];
                }
            }
            match opcode {
                0x1 | 0x2 | 0x0 => out.push(payload),
                0x8 => self.closed = true,
                0x9 => {
                    // pong 待发封顶：ping 洪泛不囤积。
                    if self.pending_pongs.len() < 16 {
                        self.pending_pongs.push(payload);
                    }
                }
                0xA => {}
                other => {
                    return Err(format!(
                        "websocket opcode 未知：{other}"
                    ))
                }
            }
        }
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        Ok(out)
    }
}

/// simple-obfs / SIP003 插件 UDP 说明：SIP003 插件是 TCP
/// 隧道，无 UDP 线格式；obfs UDP 不存在公开规范，明确报错
/// 而非自创格式冒充。
pub fn obfs_udp_error(plugin: &str) -> String {
    format!(
        "ss plugin {plugin} 不支持 UDP（SIP003 插件为 TCP 隧道，simple-obfs/v2ray-plugin 无 UDP 线格式规范）；UDP 请改用无插件节点或 UDP-over-TCP"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn md5_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        // RFC 2202 HMAC-MD5 case 1
        assert_eq!(
            hex(&hmac_md5(&[0x0b; 16], b"Hi There")),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
    }

    #[test]
    fn aes_vectors() {
        // FIPS-197 附录 C
        let key: Vec<u8> = (0..16).collect();
        let plain: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        let cipher = aes_encrypt_block(&key, &plain).unwrap();
        assert_eq!(hex(&cipher), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(aes_decrypt_block(&key, &cipher).unwrap(), plain);
        let key256: Vec<u8> = (0..32).collect();
        let cipher256 = aes_encrypt_block(&key256, &plain).unwrap();
        assert_eq!(hex(&cipher256), "8ea2b7ca516745bfeafc49904b496089");
        assert_eq!(aes_decrypt_block(&key256, &cipher256).unwrap(), plain);
    }

    #[test]
    fn blake3_vectors() {
        // BLAKE3 官方测试向量（空输入 / "abc"）
        assert_eq!(
            hex(&blake3_hash(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hex(&blake3_hash(b"abc")),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        // derive_key 与 hash 不同域、确定性
        let a = blake3_derive_key("shadowsocks 2022 identity subkey", b"material", 16);
        let b = blake3_derive_key("shadowsocks 2022 identity subkey", b"material", 16);
        assert_eq!(a, b);
        assert_ne!(a, blake3_hash(b"material")[..16].to_vec());
    }

    #[test]
    fn gzip_roundtrip_and_python_vector() {
        let data = b"hello grpc gzip world ".repeat(10);
        assert_eq!(gzip_decompress(&gzip_compress(&data), 1 << 20).unwrap(), data);
        // python gzip.compress(..., mtime=0) 向量（动态/固定 Huffman）
        let vector = [
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03,
            0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0x48, 0x2f, 0x2a, 0x48,
            0x56, 0x48, 0xaf, 0xca, 0x2c, 0x50, 0x28, 0xcf, 0x2f, 0xca,
            0x49, 0x51, 0xc8, 0x18, 0x16, 0xa2, 0x00, 0x1d, 0x04, 0xf6,
            0x0a, 0xdc, 0x00, 0x00, 0x00,
        ];
        assert_eq!(gzip_decompress(&vector, 1 << 20).unwrap(), data);
        assert!(gzip_decompress(&vector[..20], 1 << 20).is_err());
    }

    #[test]
    fn grpc_paths() {
        assert_eq!(grpc_path("", GrpcMode::Gun).unwrap(), "/GunService/Tun");
        assert_eq!(grpc_path("", GrpcMode::Multi).unwrap(), "/GunService/TunMulti");
        assert_eq!(grpc_path("mygrpc", GrpcMode::Gun).unwrap(), "/mygrpc/Tun");
        assert_eq!(grpc_path("mygrpc", GrpcMode::Multi).unwrap(), "/mygrpc/TunMulti");
        assert_eq!(
            grpc_path("/my/path/tun|tunmulti", GrpcMode::Gun).unwrap(),
            "/my/path/tun"
        );
        assert_eq!(
            grpc_path("/my/path/tun|tunmulti", GrpcMode::Multi).unwrap(),
            "/my/path/tunmulti"
        );
        assert_eq!(
            grpc_path("/custom/Stream", GrpcMode::Multi).unwrap(),
            "/custom/Stream"
        );
        assert!(grpc_path("bad name", GrpcMode::Gun).is_err());
    }

    #[test]
    fn grpc_hunk_and_compression() {
        // gun 合并、multi 多块
        let gun = grpc_encode_hunk(GrpcMode::Gun, &[b"ab", b"cd"]);
        assert_eq!(grpc_decode_hunk(&gun).unwrap(), vec![b"abcd".to_vec()]);
        let multi = grpc_encode_hunk(GrpcMode::Multi, &[b"ab", b"cd", b""]);
        assert_eq!(
            grpc_decode_hunk(&multi).unwrap(),
            vec![b"ab".to_vec(), b"cd".to_vec(), Vec::new()]
        );
        // 消息帧 + gzip flag，增量喂入
        let wire = grpc_encode_message(&multi, true);
        assert_eq!(wire[0], 1);
        let mut decoder = GrpcMessageDecoder::new();
        let mut out = Vec::new();
        for byte in &wire {
            out.extend(decoder.feed(&[*byte]).unwrap());
        }
        assert_eq!(out.len(), 3);
        let plain = grpc_encode_message(&gun, false);
        assert_eq!(plain[0], 0);
        assert_eq!(
            GrpcMessageDecoder::new().feed(&plain).unwrap(),
            vec![b"abcd".to_vec()]
        );
    }

    #[test]
    fn vmess_legacy_roundtrip() {
        let uuid = [0x11u8; 16];
        let ids = vmess_alter_ids(&uuid, 4);
        assert_eq!(ids.len(), 4);
        assert!(ids.iter().all(|id| *id != uuid));
        assert_eq!(ids, vmess_alter_ids(&uuid, 4));
        let instruction = b"\x01instruction-section-bytes";
        let wire = vmess_legacy_request_header(&uuid, 4, 2, 1_700_000_000, instruction)
            .unwrap();
        let opened = vmess_legacy_open_request_header(
            &uuid, 4, 1_700_000_010, &wire, instruction.len(),
        )
        .unwrap();
        assert_eq!(opened, instruction.to_vec());
        // 窗口外/错误 alterId 拒绝
        assert!(vmess_legacy_open_request_header(
            &uuid, 4, 1_700_001_000, &wire, instruction.len()
        )
        .is_err());
        // 响应头
        let body_key = [0x22u8; 16];
        let body_iv = [0x33u8; 16];
        let content = [0x42u8, 0, 0, 0];
        let sealed =
            vmess_legacy_seal_response_header(&body_key, &body_iv, &content).unwrap();
        let (opened, used) =
            vmess_legacy_open_response_header(&body_key, &body_iv, &sealed)
                .unwrap()
                .unwrap();
        assert_eq!(opened, content.to_vec());
        assert_eq!(used, 4);
    }

    #[test]
    fn ss2022_ipsk_headers() {
        // 16B PSK base64
        let chain = ss2022_parse_psk_chain(
            "AAECAwQFBgcICQoLDA0ODw==:EBESExQVFhcYGRobHB0eHw==",
            16,
        )
        .unwrap();
        assert_eq!(chain.len(), 2);
        let salt = [0x55u8; 16];
        let headers = ss2022_tcp_identity_headers(&chain, &salt).unwrap();
        assert_eq!(headers.len(), 16);
        let opened = ss2022_tcp_identity_open(
            &chain[0],
            &salt,
            headers[..16].try_into().unwrap(),
        )
        .unwrap();
        assert_eq!(opened.as_slice(), &blake3_hash(&chain[1])[..16]);
        let udp = ss2022_udp_identity_headers(&chain, &[0x66u8; 16]).unwrap();
        assert_eq!(udp.len(), 16);
        let plain = aes_decrypt_block(&chain[0], udp[..16].try_into().unwrap())
            .unwrap();
        for j in 0..16 {
            assert_eq!(plain[j], blake3_hash(&chain[1])[j] ^ 0x66);
        }
        assert!(ss2022_parse_psk_chain("not-base64!!", 16).is_err());
    }

    #[test]
    fn v2ray_plugin_and_ws_frames() {
        let opts = parse_v2ray_plugin_opts("tls;host=example.com;path=/ws;mux=0")
            .unwrap();
        assert!(opts.tls);
        assert_eq!(opts.host, "example.com");
        assert_eq!(opts.path, "/ws");
        assert!(parse_v2ray_plugin_opts("mode=quic").is_err());
        assert_eq!(parse_v2ray_plugin_opts("mux=4").unwrap().mux, 4);
        assert!(parse_v2ray_plugin_opts("mux=999").is_err());
        assert!(parse_v2ray_plugin_opts("mux=-1").is_err());
        let frame = ws_encode_frame(b"hello", [1, 2, 3, 4]);
        let mut decoder = WsFrameDecoder::new();
        assert_eq!(decoder.feed(&frame).unwrap(), vec![b"hello".to_vec()]);
        let big = vec![0xabu8; 70_000];
        let frame = ws_encode_frame(&big, [9, 9, 9, 9]);
        assert_eq!(decoder.feed(&frame).unwrap(), vec![big]);
        assert!(obfs_udp_error("obfs").contains("不支持 UDP"));
    }
}
