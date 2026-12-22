// 本文件位于 Core/：App 与 Tunnel 共享。
// CryptoKit 缺失的密码原语自研实现（零第三方依赖）：
// - BLAKE3（hash / derive_key 模式，Shadowsocks 2022 子密钥派生用）
// - AES 单块加解密（ECB 语义，SS2022 UDP separate header 与
//   VMess AuthID 用；CryptoKit 无 AES-ECB 暴露）
// - HChaCha20 / XChaCha20-Poly1305（SS2022 ChaCha UDP 用；
//   CryptoKit 只有 12 字节 nonce 的 ChaChaPoly）
// - CRC32（IEEE，VMess AuthID 用）
// 均按公开规范（BLAKE3 论文、FIPS 197、draft-irtf-cfrg-xchacha）
// 独立实现，测试向量见 Tests/ProtocolBatchATests.swift。
import Foundation

// MARK: - BLAKE3

/// BLAKE3 的 hash 与 derive_key 两种模式（keyed 模式暂不需要，未暴露）。
/// 输入按 1024 字节 chunk 切分、chunk 内 64 字节 block，父节点合并
/// 遵循官方树形规则；输出可任意长度（XOF）。
enum Blake3 {
    private static let iv: [UInt32] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ]
    private static let messagePermutation = [2, 6, 3, 10, 7, 0, 4, 13,
                                             1, 11, 12, 5, 9, 14, 15, 8]
    private static let chunkStart: UInt32 = 1
    private static let chunkEnd: UInt32 = 2
    private static let parent: UInt32 = 4
    private static let root: UInt32 = 8
    private static let deriveKeyContext: UInt32 = 32
    private static let deriveKeyMaterial: UInt32 = 64

    /// 普通哈希，默认输出 32 字节。
    static func hash(_ input: Data, outputLength: Int = 32) -> Data {
        output(of: input, keyWords: iv, flags: 0)
            .rootBytes(outputLength)
    }

    /// derive_key 模式：先以 DERIVE_KEY_CONTEXT 哈希 context 字符串
    /// 得到 context key，再以 DERIVE_KEY_MATERIAL 哈希 key material。
    /// context 须为硬编码的应用专属字符串（规范要求）。
    static func deriveKey(context: String, keyMaterial: Data,
                          outputLength: Int = 32) -> Data {
        let contextKey = output(of: Data(context.utf8), keyWords: iv,
                                flags: deriveKeyContext).rootBytes(32)
        return output(of: keyMaterial, keyWords: words(from: contextKey),
                      flags: deriveKeyMaterial).rootBytes(outputLength)
    }

    // MARK: 内部结构

    /// 一个节点的输出对象：压缩函数的输入参数打包，
    /// chaining value 与 root 输出都由它推导。
    private struct Output {
        let inputCV: [UInt32]
        let block: [UInt8]        // 恰好 64 字节（不足补零）
        let counter: UInt64
        let blockLength: UInt32
        let flags: UInt32

        var chainingValue: [UInt32] {
            Array(compress(cv: inputCV, block: block, counter: counter,
                           blockLength: blockLength, flags: flags).prefix(8))
        }

        func rootBytes(_ length: Int) -> Data {
            var out = Data()
            var outputCounter: UInt64 = 0
            while out.count < length {
                let words = compress(cv: inputCV, block: block,
                                     counter: outputCounter,
                                     blockLength: blockLength,
                                     flags: flags | root)
                for word in words {
                    out.append(UInt8(word & 0xFF))
                    out.append(UInt8((word >> 8) & 0xFF))
                    out.append(UInt8((word >> 16) & 0xFF))
                    out.append(UInt8((word >> 24) & 0xFF))
                }
                outputCounter += 1
            }
            return Data(out.prefix(length))
        }
    }

    /// 整棵树的根输出对象。
    private static func output(of input: Data, keyWords: [UInt32],
                               flags: UInt32) -> Output {
        let bytes = [UInt8](input)
        // chunk 列表；空输入是一个空 chunk。
        var chunks: [[UInt8]] = []
        if bytes.isEmpty {
            chunks = [[]]
        } else {
            var offset = 0
            while offset < bytes.count {
                chunks.append(Array(bytes[offset..<min(offset + 1024, bytes.count)]))
                offset += 1024
            }
        }

        // 左到右合并：非末尾 chunk 的 CV 入栈，栈深由已合并 chunk
        // 总数的二进制尾随零决定（官方增量合并规则）。
        var stack: [[UInt32]] = []
        for (index, chunk) in chunks.enumerated() {
            let chunkOutput = output(ofChunk: chunk, counter: UInt64(index),
                                     keyWords: keyWords, flags: flags)
            if index == chunks.count - 1 {
                var result = chunkOutput
                while let left = stack.popLast() {
                    result = parentOutput(leftCV: left,
                                          rightCV: result.chainingValue,
                                          keyWords: keyWords, flags: flags)
                }
                return result
            }
            var cv = chunkOutput.chainingValue
            var totalChunks = index + 1
            while totalChunks & 1 == 0 {
                let left = stack.removeLast()
                cv = parentOutput(leftCV: left, rightCV: cv,
                                  keyWords: keyWords, flags: flags).chainingValue
                totalChunks >>= 1
            }
            stack.append(cv)
        }
        fatalError("unreachable: chunks 非空")
    }

    private static func output(ofChunk chunk: [UInt8], counter: UInt64,
                               keyWords: [UInt32], flags: UInt32) -> Output {
        var cv = keyWords
        var blocks: [[UInt8]] = []
        if chunk.isEmpty {
            blocks = [[]]
        } else {
            var offset = 0
            while offset < chunk.count {
                blocks.append(Array(chunk[offset..<min(offset + 64, chunk.count)]))
                offset += 64
            }
        }
        for (index, block) in blocks.enumerated() {
            var blockFlags = flags
            if index == 0 { blockFlags |= chunkStart }
            if index == blocks.count - 1 {
                return Output(inputCV: cv, block: padded(block), counter: counter,
                              blockLength: UInt32(block.count),
                              flags: blockFlags | chunkEnd)
            }
            cv = Array(compress(cv: cv, block: padded(block), counter: counter,
                                blockLength: 64, flags: blockFlags).prefix(8))
        }
        fatalError("unreachable: blocks 非空")
    }

    private static func parentOutput(leftCV: [UInt32], rightCV: [UInt32],
                                     keyWords: [UInt32], flags: UInt32) -> Output {
        var block: [UInt8] = []
        for word in leftCV + rightCV {
            block.append(UInt8(word & 0xFF))
            block.append(UInt8((word >> 8) & 0xFF))
            block.append(UInt8((word >> 16) & 0xFF))
            block.append(UInt8((word >> 24) & 0xFF))
        }
        return Output(inputCV: keyWords, block: block, counter: 0,
                      blockLength: 64, flags: flags | parent)
    }

    private static func padded(_ block: [UInt8]) -> [UInt8] {
        block + [UInt8](repeating: 0, count: 64 - block.count)
    }

    private static func words(from data: Data) -> [UInt32] {
        let bytes = [UInt8](data)
        return (0..<8).map { i -> UInt32 in
            let b0 = UInt32(bytes[i * 4])
            let b1 = UInt32(bytes[i * 4 + 1]) << 8
            let b2 = UInt32(bytes[i * 4 + 2]) << 16
            let b3 = UInt32(bytes[i * 4 + 3]) << 24
            return b0 | b1 | b2 | b3
        }
    }

    /// 压缩函数：7 轮 G 函数，消息字每轮按固定置换重排。
    private static func compress(cv: [UInt32], block: [UInt8],
                                 counter: UInt64, blockLength: UInt32,
                                 flags: UInt32) -> [UInt32] {
        var message: [UInt32] = (0..<16).map { i -> UInt32 in
            let b0 = UInt32(block[i * 4])
            let b1 = UInt32(block[i * 4 + 1]) << 8
            let b2 = UInt32(block[i * 4 + 2]) << 16
            let b3 = UInt32(block[i * 4 + 3]) << 24
            return b0 | b1 | b2 | b3
        }
        var state = cv + [iv[0], iv[1], iv[2], iv[3],
                          UInt32(counter & 0xFFFF_FFFF),
                          UInt32(counter >> 32), blockLength, flags]
        for _ in 0..<7 {
            g(&state, 0, 4, 8, 12, message[0], message[1])
            g(&state, 1, 5, 9, 13, message[2], message[3])
            g(&state, 2, 6, 10, 14, message[4], message[5])
            g(&state, 3, 7, 11, 15, message[6], message[7])
            g(&state, 0, 5, 10, 15, message[8], message[9])
            g(&state, 1, 6, 11, 12, message[10], message[11])
            g(&state, 2, 7, 8, 13, message[12], message[13])
            g(&state, 3, 4, 9, 14, message[14], message[15])
            message = messagePermutation.map { message[$0] }
        }
        var out = [UInt32](repeating: 0, count: 16)
        for i in 0..<8 {
            out[i] = state[i] ^ state[i + 8]
            out[i + 8] = state[i + 8] ^ cv[i]
        }
        return out
    }

    private static func g(_ s: inout [UInt32], _ a: Int, _ b: Int,
                          _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32) {
        s[a] = s[a] &+ s[b] &+ x
        s[d] = rotr(s[d] ^ s[a], 16)
        s[c] = s[c] &+ s[d]
        s[b] = rotr(s[b] ^ s[c], 12)
        s[a] = s[a] &+ s[b] &+ y
        s[d] = rotr(s[d] ^ s[a], 8)
        s[c] = s[c] &+ s[d]
        s[b] = rotr(s[b] ^ s[c], 7)
    }

    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x >> n) | (x << (32 - n))
    }
}

// MARK: - AES 单块（FIPS 197）

/// AES-128/192/256 单块加解密。S-box 由 GF(2^8) 求逆 + 仿射变换
/// 现场生成，避免抄 256 项常量表；正确性由 FIPS 197 向量测试锁定。
/// 仅供协议规定的单块 ECB 场景（SS2022 UDP separate header、
/// VMess AuthID），不要拿来加密任意数据。
enum AESBlock {
    /// 加密一个 16 字节块。key 须为 16/24/32 字节。
    static func encrypt(key: Data, block: Data) -> Data {
        precondition([16, 24, 32].contains(key.count) && block.count == 16)
        let (roundKeys, rounds) = expandKey([UInt8](key))
        var state = [UInt8](block)   // state[r + 4c]，列主序
        addRoundKey(&state, roundKeys, 0)
        for round in 1..<rounds {
            subBytes(&state, inverse: false)
            shiftRows(&state, inverse: false)
            mixColumns(&state, inverse: false)
            addRoundKey(&state, roundKeys, round)
        }
        subBytes(&state, inverse: false)
        shiftRows(&state, inverse: false)
        addRoundKey(&state, roundKeys, rounds)
        return Data(state)
    }

    /// 解密一个 16 字节块。
    static func decrypt(key: Data, block: Data) -> Data {
        precondition([16, 24, 32].contains(key.count) && block.count == 16)
        let (roundKeys, rounds) = expandKey([UInt8](key))
        var state = [UInt8](block)
        addRoundKey(&state, roundKeys, rounds)
        for round in stride(from: rounds - 1, through: 1, by: -1) {
            shiftRows(&state, inverse: true)
            subBytes(&state, inverse: true)
            addRoundKey(&state, roundKeys, round)
            mixColumns(&state, inverse: true)
        }
        shiftRows(&state, inverse: true)
        subBytes(&state, inverse: true)
        addRoundKey(&state, roundKeys, 0)
        return Data(state)
    }

    // MARK: S-box 生成

    private static let sBox: [UInt8] = (0..<256).map { i in
        let inv = gfInverse(UInt8(i))
        var s = inv
        for rot in 1...4 {
            s ^= (inv << rot) | (inv >> (8 - rot))
        }
        return s ^ 0x63
    }
    private static let inverseSBox: [UInt8] = {
        var table = [UInt8](repeating: 0, count: 256)
        for (i, v) in sBox.enumerated() { table[Int(v)] = UInt8(i) }
        return table
    }()

    private static func gfMultiply(_ a: UInt8, _ b: UInt8) -> UInt8 {
        var a = a, b = b, result: UInt8 = 0
        while b != 0 {
            if b & 1 != 0 { result ^= a }
            a = (a & 0x80) != 0 ? (a << 1) ^ 0x1B : a << 1
            b >>= 1
        }
        return result
    }

    private static func gfInverse(_ a: UInt8) -> UInt8 {
        if a == 0 { return 0 }
        var result: UInt8 = 1
        var base = a
        var exponent = 254
        while exponent != 0 {
            if exponent & 1 != 0 { result = gfMultiply(result, base) }
            base = gfMultiply(base, base)
            exponent >>= 1
        }
        return result
    }

    // MARK: 轮函数

    private static func expandKey(_ key: [UInt8]) -> (words: [[UInt8]], rounds: Int) {
        let nk = key.count / 4
        let rounds = nk + 6
        var words: [[UInt8]] = (0..<nk).map { Array(key[$0 * 4..<$0 * 4 + 4]) }
        var rcon: UInt8 = 1
        for i in nk..<(4 * (rounds + 1)) {
            var temp = words[i - 1]
            if i % nk == 0 {
                temp = [sBox[Int(temp[1])] ^ rcon, sBox[Int(temp[2])],
                        sBox[Int(temp[3])], sBox[Int(temp[0])]]
                rcon = gfMultiply(rcon, 2)
            } else if nk > 6, i % nk == 4 {
                temp = temp.map { sBox[Int($0)] }
            }
            words.append((0..<4).map { words[i - nk][$0] ^ temp[$0] })
        }
        return (words, rounds)
    }

    private static func addRoundKey(_ state: inout [UInt8],
                                    _ roundKeys: [[UInt8]], _ round: Int) {
        for column in 0..<4 {
            for row in 0..<4 {
                state[row + 4 * column] ^= roundKeys[round * 4 + column][row]
            }
        }
    }

    private static func subBytes(_ state: inout [UInt8], inverse: Bool) {
        let table = inverse ? inverseSBox : sBox
        for i in state.indices { state[i] = table[Int(state[i])] }
    }

    private static func shiftRows(_ state: inout [UInt8], inverse: Bool) {
        let old = state
        for row in 0..<4 {
            for column in 0..<4 {
                let sourceColumn = inverse
                    ? (column - row + 4) % 4
                    : (column + row) % 4
                state[row + 4 * column] = old[row + 4 * sourceColumn]
            }
        }
    }

    private static func mixColumns(_ state: inout [UInt8], inverse: Bool) {
        for column in 0..<4 {
            let a = (0..<4).map { state[$0 + 4 * column] }
            if inverse {
                state[0 + 4 * column] = gfMultiply(a[0], 14) ^ gfMultiply(a[1], 11)
                    ^ gfMultiply(a[2], 13) ^ gfMultiply(a[3], 9)
                state[1 + 4 * column] = gfMultiply(a[0], 9) ^ gfMultiply(a[1], 14)
                    ^ gfMultiply(a[2], 11) ^ gfMultiply(a[3], 13)
                state[2 + 4 * column] = gfMultiply(a[0], 13) ^ gfMultiply(a[1], 9)
                    ^ gfMultiply(a[2], 14) ^ gfMultiply(a[3], 11)
                state[3 + 4 * column] = gfMultiply(a[0], 11) ^ gfMultiply(a[1], 13)
                    ^ gfMultiply(a[2], 9) ^ gfMultiply(a[3], 14)
            } else {
                state[0 + 4 * column] = gfMultiply(a[0], 2) ^ gfMultiply(a[1], 3)
                    ^ a[2] ^ a[3]
                state[1 + 4 * column] = a[0] ^ gfMultiply(a[1], 2)
                    ^ gfMultiply(a[2], 3) ^ a[3]
                state[2 + 4 * column] = a[0] ^ a[1] ^ gfMultiply(a[2], 2)
                    ^ gfMultiply(a[3], 3)
                state[3 + 4 * column] = gfMultiply(a[0], 3) ^ a[1] ^ a[2]
                    ^ gfMultiply(a[3], 2)
            }
        }
    }
}

// MARK: - HChaCha20 / XChaCha20-Poly1305

/// XChaCha20-Poly1305（24 字节 nonce）：HChaCha20 从 key 与 nonce
/// 前 16 字节派生子密钥，再以 nonce = 0x00000000 || nonce[16..<24]
/// 做 ChaCha20-Poly1305 AEAD（RFC 8439）。
/// AEAD 本体自研纯 Swift 实现，不走 CryptoKit ChaChaPoly：
/// CI 的 x86_64 模拟器上该路径曾反复使测试进程 unexpected exit
/// 并挂起重启（200 测试 0 断言失败但步骤耗时 15 分钟），
/// 纯实现同时让本文件零 CryptoKit 依赖、行为跨平台一致。
/// 正确性由 RFC 8439 向量与 draft-irtf-cfrg-xchacha 向量锁定
/// （Tests/ProtocolBatchATests.swift CryptoPrimitiveTests）。
enum XChaChaPoly {
    static func hChaCha20(key: Data, nonce16: Data) -> Data {
        // 不用 precondition：长度异常时补零/截断到固定尺寸，
        // 避免测试进程因 trap 崩溃重启（seal/open 已先校验长度抛错）。
        var state: [UInt32] = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
                               0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        let keyBytes = [UInt8](key)
        let nonceBytes = [UInt8](nonce16)
        for i in 0..<8 {
            state[4 + i] = littleEndianWord(keyBytes, offset: i * 4)
        }
        for i in 0..<4 {
            state[12 + i] = littleEndianWord(nonceBytes, offset: i * 4)
        }
        for _ in 0..<10 {
            quarterRound(&state, 0, 4, 8, 12)
            quarterRound(&state, 1, 5, 9, 13)
            quarterRound(&state, 2, 6, 10, 14)
            quarterRound(&state, 3, 7, 11, 15)
            quarterRound(&state, 0, 5, 10, 15)
            quarterRound(&state, 1, 6, 11, 12)
            quarterRound(&state, 2, 7, 8, 13)
            quarterRound(&state, 3, 4, 9, 14)
        }
        var out = Data()
        for word in [state[0], state[1], state[2], state[3],
                     state[12], state[13], state[14], state[15]] {
            out.append(UInt8(word & 0xFF))
            out.append(UInt8((word >> 8) & 0xFF))
            out.append(UInt8((word >> 16) & 0xFF))
            out.append(UInt8((word >> 24) & 0xFF))
        }
        return out
    }

    /// 返回 ciphertext || tag（16 字节）。
    static func seal(_ plaintext: Data, key: Data, nonce24: Data) throws -> Data {
        guard key.count == 32, nonce24.count == 24 else {
            throw Upstream.UpstreamError.handshakeFailed("XChaCha20-Poly1305 key/nonce 长度错误")
        }
        let subkey = hChaCha20(key: key, nonce16: Data(nonce24.prefix(16)))
        let nonce = Data([0, 0, 0, 0]) + Data(nonce24.suffix(8))
        return ChaChaPoly1305.seal(plaintext, key: subkey, nonce12: nonce)
    }

    /// 解密 ciphertext || tag，校验失败抛错。
    static func open(_ sealed: Data, key: Data, nonce24: Data) throws -> Data {
        guard sealed.count >= 16, key.count == 32, nonce24.count == 24 else {
            throw Upstream.UpstreamError.handshakeFailed("XChaCha20-Poly1305 密文过短或 key/nonce 长度错误")
        }
        let subkey = hChaCha20(key: key, nonce16: Data(nonce24.prefix(16)))
        let nonce = Data([0, 0, 0, 0]) + Data(nonce24.suffix(8))
        guard let plaintext = ChaChaPoly1305.open(sealed, key: subkey,
                                                  nonce12: nonce) else {
            throw Upstream.UpstreamError.handshakeFailed("XChaCha20-Poly1305 认证失败")
        }
        return plaintext
    }

    private static func littleEndianWord(_ bytes: [UInt8], offset: Int) -> UInt32 {
        func byte(_ index: Int) -> UInt32 {
            index < bytes.count ? UInt32(bytes[index]) : 0
        }
        return byte(offset) | (byte(offset + 1) << 8)
            | (byte(offset + 2) << 16) | (byte(offset + 3) << 24)
    }

    private static func quarterRound(_ s: inout [UInt32], _ a: Int, _ b: Int,
                                     _ c: Int, _ d: Int) {
        s[a] = s[a] &+ s[b]; s[d] ^= s[a]; s[d] = (s[d] << 16) | (s[d] >> 16)
        s[c] = s[c] &+ s[d]; s[b] ^= s[c]; s[b] = (s[b] << 12) | (s[b] >> 20)
        s[a] = s[a] &+ s[b]; s[d] ^= s[a]; s[d] = (s[d] << 8) | (s[d] >> 24)
        s[c] = s[c] &+ s[d]; s[b] ^= s[c]; s[b] = (s[b] << 7) | (s[b] >> 25)
    }
}


// MARK: - ChaCha20-Poly1305（RFC 8439，纯 Swift）

/// ChaCha20-Poly1305 AEAD（12 字节 nonce、无 AAD 场景；
/// 内部保留 AAD 参数供向量测试）。Poly1305 用 26-bit limb
/// 实现（乘积 52-bit、5 项求和不溢出 UInt64）。
enum ChaChaPoly1305 {
    /// 返回 ciphertext || tag（16 字节）。key 32 字节、nonce12 12 字节，
    /// 调用方已校验长度；长度异常时按补零处理不 trap。
    static func seal(_ plaintext: Data, key: Data, nonce12: Data,
                     aad: Data = Data()) -> Data {
        let polyKey = Data(chachaBlock(key: key, counter: 0,
                                       nonce12: nonce12).prefix(32))
        let ciphertext = chachaXOR(plaintext, key: key, counter: 1,
                                   nonce12: nonce12)
        let tag = poly1305(macData(aad: aad, ciphertext: ciphertext),
                           key: polyKey)
        return ciphertext + tag
    }

    /// 解密 ciphertext || tag；认证失败返回 nil。
    static func open(_ sealed: Data, key: Data, nonce12: Data,
                     aad: Data = Data()) -> Data? {
        guard sealed.count >= 16 else { return nil }
        let ciphertext = Data(sealed.prefix(sealed.count - 16))
        let tag = Data(sealed.suffix(16))
        let polyKey = Data(chachaBlock(key: key, counter: 0,
                                       nonce12: nonce12).prefix(32))
        let expected = poly1305(macData(aad: aad, ciphertext: ciphertext),
                                key: polyKey)
        var diff: UInt8 = 0
        for i in 0..<16 { diff |= expected[expected.startIndex + i] ^ tag[tag.startIndex + i] }
        guard diff == 0 else { return nil }
        return chachaXOR(ciphertext, key: key, counter: 1, nonce12: nonce12)
    }

    private static func macData(aad: Data, ciphertext: Data) -> Data {
        var out = Data()
        out += aad
        out += Data(repeating: 0, count: (16 - aad.count % 16) % 16)
        out += ciphertext
        out += Data(repeating: 0, count: (16 - ciphertext.count % 16) % 16)
        for length in [aad.count, ciphertext.count] {
            var value = UInt64(length)
            for _ in 0..<8 {
                out.append(UInt8(value & 0xFF))
                value >>= 8
            }
        }
        return out
    }

    // MARK: ChaCha20

    private static func chachaBlock(key: Data, counter: UInt32,
                                    nonce12: Data) -> Data {
        let keyBytes = [UInt8](key)
        let nonceBytes = [UInt8](nonce12)
        var state: [UInt32] = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
                               0, 0, 0, 0, 0, 0, 0, 0, counter, 0, 0, 0]
        for i in 0..<8 {
            state[4 + i] = word(keyBytes, offset: i * 4)
        }
        for i in 0..<3 {
            state[13 + i] = word(nonceBytes, offset: i * 4)
        }
        var working = state
        for _ in 0..<10 {
            quarterRound(&working, 0, 4, 8, 12)
            quarterRound(&working, 1, 5, 9, 13)
            quarterRound(&working, 2, 6, 10, 14)
            quarterRound(&working, 3, 7, 11, 15)
            quarterRound(&working, 0, 5, 10, 15)
            quarterRound(&working, 1, 6, 11, 12)
            quarterRound(&working, 2, 7, 8, 13)
            quarterRound(&working, 3, 4, 9, 14)
        }
        var out = Data()
        for i in 0..<16 {
            let value = working[i] &+ state[i]
            out.append(UInt8(value & 0xFF))
            out.append(UInt8((value >> 8) & 0xFF))
            out.append(UInt8((value >> 16) & 0xFF))
            out.append(UInt8((value >> 24) & 0xFF))
        }
        return out
    }

    private static func chachaXOR(_ data: Data, key: Data, counter: UInt32,
                                  nonce12: Data) -> Data {
        var out = Data()
        out.reserveCapacity(data.count)
        var blockCounter = counter
        var offset = data.startIndex
        while offset < data.endIndex {
            let keystream = chachaBlock(key: key, counter: blockCounter,
                                        nonce12: nonce12)
            blockCounter &+= 1
            let chunk = data[offset..<min(offset + 64, data.endIndex)]
            for (index, byte) in chunk.enumerated() {
                out.append(byte ^ keystream[keystream.startIndex + index])
            }
            offset += chunk.count
        }
        return out
    }

    private static func word(_ bytes: [UInt8], offset: Int) -> UInt32 {
        func byte(_ index: Int) -> UInt32 {
            index < bytes.count ? UInt32(bytes[index]) : 0
        }
        return byte(offset) | (byte(offset + 1) << 8)
            | (byte(offset + 2) << 16) | (byte(offset + 3) << 24)
    }

    private static func quarterRound(_ s: inout [UInt32], _ a: Int, _ b: Int,
                                     _ c: Int, _ d: Int) {
        s[a] = s[a] &+ s[b]; s[d] ^= s[a]; s[d] = (s[d] << 16) | (s[d] >> 16)
        s[c] = s[c] &+ s[d]; s[b] ^= s[c]; s[b] = (s[b] << 12) | (s[b] >> 20)
        s[a] = s[a] &+ s[b]; s[d] ^= s[a]; s[d] = (s[d] << 8) | (s[d] >> 24)
        s[c] = s[c] &+ s[d]; s[b] ^= s[c]; s[b] = (s[b] << 7) | (s[b] >> 25)
    }

    // MARK: Poly1305（26-bit limb）

    private static let limbMask: UInt64 = 0x3FF_FFFF

    private static func poly1305(_ message: Data, key: Data) -> Data {
        let keyBytes = [UInt8](key)
        var rBytes = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 where i < keyBytes.count { rBytes[i] = keyBytes[i] }
        // clamp
        rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15
        rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252
        let r = limbs(from: rBytes)
        let s = r.map { $0 * 5 }
        var h: [UInt64] = [0, 0, 0, 0, 0]

        let messageBytes = [UInt8](message)
        var offset = 0
        while offset < messageBytes.count {
            let blockLength = min(16, messageBytes.count - offset)
            var block = [UInt8](messageBytes[offset..<(offset + blockLength)])
            block.append(1)   // 2^(8*blockLength) 项
            let blockLimbs = limbs(from: block)
            for i in 0..<5 { h[i] += blockLimbs[i] }
            // h = h * r mod (2^130 - 5)
            var d: [UInt64] = [0, 0, 0, 0, 0]
            for i in 0..<5 {
                var acc: UInt64 = 0
                for j in 0..<5 {
                    if j <= i {
                        acc += h[j] * r[i - j]
                    } else {
                        acc += h[j] * s[i - j + 5]
                    }
                }
                d[i] = acc
            }
            var carry: UInt64 = 0
            for i in 0..<5 {
                d[i] += carry
                carry = d[i] >> 26
                h[i] = d[i] & limbMask
            }
            h[0] += carry * 5
            carry = h[0] >> 26
            h[0] &= limbMask
            h[1] += carry
            offset += blockLength
        }

        // 全进位传播（两遍保证每 limb < 2^26）
        for _ in 0..<2 {
            var carry: UInt64 = 0
            for i in 0..<5 {
                h[i] += carry
                carry = h[i] >> 26
                h[i] &= limbMask
            }
            h[0] += carry * 5
            carry = h[0] >> 26
            h[0] &= limbMask
            h[1] += carry
        }

        // g = h + 5 - 2^130；h >= p 时选 g，否则选 h
        var g: [Int64] = [0, 0, 0, 0, 0]
        var carry: Int64 = 5
        for i in 0..<5 {
            g[i] = Int64(h[i]) + carry
            carry = g[i] >> 26
            g[i] &= Int64(limbMask)
        }
        g[4] -= Int64(1) << 26
        let selected: [UInt64] = g[4] < 0 ? h : g.map { UInt64($0) }

        // 序列化 selected（mod 2^128）并加 pad（key 后 16 字节）
        var out = bytes(fromLimbs: selected)
        var addCarry: UInt32 = 0
        for i in 0..<16 {
            let padByte: UInt32 = 16 + i < keyBytes.count
                ? UInt32(keyBytes[16 + i]) : 0
            let sum = UInt32(out[i]) + padByte + addCarry
            out[i] = UInt8(sum & 0xFF)
            addCarry = sum >> 8
        }
        return Data(out)
    }

    /// 小端字节串 → 5 个 26-bit limb（不足补零）。
    private static func limbs(from bytes: [UInt8]) -> [UInt64] {
        (0..<5).map { limb in
            var value: UInt64 = 0
            for bit in 0..<26 {
                let position = limb * 26 + bit
                let byteIndex = position / 8
                if byteIndex < bytes.count,
                   (bytes[byteIndex] >> UInt8(position % 8)) & 1 == 1 {
                    value |= UInt64(1) << UInt64(bit)
                }
            }
            return value
        }
    }

    /// 5 个 26-bit limb → 16 字节小端（截断到 128 bit）。
    private static func bytes(fromLimbs limbs: [UInt64]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 16)
        for byteIndex in 0..<16 {
            var value: UInt8 = 0
            for bit in 0..<8 {
                let position = byteIndex * 8 + bit
                let limb = position / 26
                if limb < limbs.count,
                   (limbs[limb] >> UInt64(position % 26)) & 1 == 1 {
                    value |= UInt8(1) << UInt8(bit)
                }
            }
            out[byteIndex] = value
        }
        return out
    }
}

// MARK: - CRC32（IEEE 802.3，VMess AuthID 用）

enum CRC32 {
    private static let table: [UInt32] = (0..<256).map { i in
        var crc = UInt32(i)
        for _ in 0..<8 {
            crc = (crc & 1) != 0 ? 0xEDB88320 ^ (crc >> 1) : crc >> 1
        }
        return crc
    }

    static func checksum(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in data {
            crc = table[Int((crc ^ UInt32(byte)) & 0xFF)] ^ (crc >> 8)
        }
        return crc ^ 0xFFFF_FFFF
    }
}
