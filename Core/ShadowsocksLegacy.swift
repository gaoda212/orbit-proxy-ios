import Foundation
import CryptoKit

/// Shadowsocks 旧流加密（SIP001 前）：aes-*-cfb/ctr、chacha20、
/// chacha20-ietf、salsa20、rc4-md5。IV 明文前缀 + 流加密，
/// 密钥 EVP_BytesToKey。无完整性保护，仅兼容旧节点。
enum ShadowsocksLegacy {
    struct Spec {
        let name: String
        let keyLength: Int
        let ivLength: Int
    }

    static func spec(_ raw: String) -> Spec? {
        let name = raw.lowercased()
            .trimmingCharacters(in: .whitespaces)
        switch name {
        case "aes-128-cfb", "aes-128-ctr":
            return Spec(name: name, keyLength: 16, ivLength: 16)
        case "aes-192-cfb", "aes-192-ctr":
            return Spec(name: name, keyLength: 24, ivLength: 16)
        case "aes-256-cfb", "aes-256-ctr":
            return Spec(name: name, keyLength: 32, ivLength: 16)
        case "chacha20", "salsa20":
            return Spec(name: name, keyLength: 32, ivLength: 8)
        case "chacha20-ietf":
            return Spec(name: "chacha20-ietf", keyLength: 32, ivLength: 12)
        case "rc4-md5":
            return Spec(name: "rc4-md5", keyLength: 16, ivLength: 16)
        default:
            return nil
        }
    }

    /// 流加密器（加密=解密，XOR keystream；CFB 需反馈密文单独处理）。
    final class Cipher {
        private let spec: Spec
        private let key: Data
        private var iv: Data
        private var keystream = Data()
        private var offset = 0
        private var counter: UInt64 = 0
        private var rc4State: [UInt8] = []
        private var rc4I = 0
        private var rc4J = 0
        /// CFB 当前块已产生的密文字节（跨 process 调用累积，
        /// 满 16 字节即下一块的反馈寄存器）。
        private var cfbFeedback = Data()
        private let lock = NSLock()

        init(spec: Spec, key: Data, iv: Data) {
            self.spec = spec
            self.key = key
            self.iv = iv
            if spec.name == "rc4-md5" {
                let sessionKey = Data(Insecure.MD5.hash(data: key + iv))
                rc4State = (0...255).map { UInt8($0) }
                var j = 0
                for i in 0...255 {
                    j = (j + Int(rc4State[i])
                        + Int(sessionKey[i % sessionKey.count])) & 0xFF
                    rc4State.swapAt(i, j)
                }
            }
        }

        func process(_ data: Data, encrypting: Bool) -> Data {
            lock.lock()
            defer { lock.unlock() }
            if spec.name.hasSuffix("-cfb") {
                return processCFB(data, encrypting: encrypting)
            }
            // data 可能是切片（startIndex != 0），按字节数组处理。
            let bytes = [UInt8](data)
            var out = Data(count: bytes.count)
            for index in bytes.indices {
                if offset >= keystream.count {
                    keystream = nextKeystreamBlock()
                    offset = 0
                }
                out[index] = bytes[index] ^ keystream[offset]
                offset += 1
            }
            return out
        }

        private func processCFB(_ data: Data, encrypting: Bool) -> Data {
            // CFB128：keystream = AES(prev ciphertext block)
            var out = Data()
            var index = data.startIndex
            while index < data.endIndex {
                if offset >= keystream.count {
                    keystream = AESBlock.encrypt(key: key, block: iv)
                    offset = 0
                }
                let take = min(16 - offset, data.endIndex - index)
                var block = Data()
                for i in 0..<take {
                    block.append(data[index + i] ^ keystream[offset + i])
                }
                // 反馈：加密用输出密文，解密用输入密文。跨调用
                // 分片时累积本块已产生的全部密文字节，满 16 即
                // 下一块反馈寄存器（旧实现拼旧 IV 尾部，分片
                // 边界非 16 倍数时必然失步）。
                let feedback = encrypting ? block
                    : Data(data[index..<(index + take)])
                cfbFeedback += feedback
                if cfbFeedback.count == 16 {
                    iv = cfbFeedback
                    cfbFeedback = Data()
                }
                out += block
                offset += take
                index += take
            }
            return out
        }

        private func nextKeystreamBlock() -> Data {
            switch spec.name {
            case "aes-128-ctr", "aes-192-ctr", "aes-256-ctr":
                var block = [UInt8](iv)
                var carry = counter
                // CTR：IV 作 128 位大端计数器 + counter
                var position = 15
                while carry > 0, position >= 0 {
                    let sum = UInt64(block[position]) + (carry & 0xFF)
                    block[position] = UInt8(sum & 0xFF)
                    carry = (carry >> 8) + (sum >> 8)
                    position -= 1
                }
                counter += 1
                return AESBlock.encrypt(key: key, block: Data(block))
            case "chacha20":
                defer { counter += 1 }
                return Self.chachaBlock(key: key, nonce8: iv,
                                        counter: counter)
            case "chacha20-ietf":
                defer { counter += 1 }
                return Self.chachaBlockIETF(key: key, nonce12: iv,
                                            counter: UInt32(counter))
            case "salsa20":
                defer { counter += 1 }
                return Self.salsaBlock(key: key, nonce8: iv,
                                       counter: counter)
            case "rc4-md5":
                var out = Data(count: 1024)
                for index in out.indices {
                    rc4I = (rc4I + 1) & 0xFF
                    rc4J = (rc4J + Int(rc4State[rc4I])) & 0xFF
                    rc4State.swapAt(rc4I, rc4J)
                    out[index] = rc4State[
                        (Int(rc4State[rc4I]) + Int(rc4State[rc4J])) & 0xFF]
                }
                return out
            default:
                return Data(count: 16)
            }
        }

        // MARK: ChaCha20 / Salsa20 块

        private static func words(_ data: Data) -> [UInt32] {
            let bytes = [UInt8](data)
            return stride(from: 0, to: bytes.count, by: 4).map { offset in
                UInt32(bytes[offset])
                    | UInt32(bytes[offset + 1]) << 8
                    | UInt32(bytes[offset + 2]) << 16
                    | UInt32(bytes[offset + 3]) << 24
            }
        }

        private static func serialize(_ words: [UInt32]) -> Data {
            var out = Data()
            for word in words {
                out.append(UInt8(word & 0xFF))
                out.append(UInt8((word >> 8) & 0xFF))
                out.append(UInt8((word >> 16) & 0xFF))
                out.append(UInt8((word >> 24) & 0xFF))
            }
            return out
        }

        private static func quarterRound(_ s: inout [UInt32],
                                         _ a: Int, _ b: Int,
                                         _ c: Int, _ d: Int) {
            s[a] &+= s[b]; s[d] ^= s[a]; s[d] = (s[d] << 16) | (s[d] >> 16)
            s[c] &+= s[d]; s[b] ^= s[c]; s[b] = (s[b] << 12) | (s[b] >> 20)
            s[a] &+= s[b]; s[d] ^= s[a]; s[d] = (s[d] << 8) | (s[d] >> 24)
            s[c] &+= s[d]; s[b] ^= s[c]; s[b] = (s[b] << 7) | (s[b] >> 25)
        }

        static func chachaBlock(key: Data, nonce8: Data,
                                counter: UInt64) -> Data {
            var state: [UInt32] = [0x61707865, 0x3320646e,
                                   0x79622d32, 0x6b206574]
            state += words(key)
            state += [UInt32(counter & 0xFFFFFFFF),
                      UInt32(counter >> 32)]
            state += words(nonce8)
            return chachaRounds(state)
        }

        static func chachaBlockIETF(key: Data, nonce12: Data,
                                    counter: UInt32) -> Data {
            var state: [UInt32] = [0x61707865, 0x3320646e,
                                   0x79622d32, 0x6b206574]
            state += words(key)
            state += [counter]
            state += words(nonce12)
            return chachaRounds(state)
        }

        private static func chachaRounds(_ initial: [UInt32]) -> Data {
            var s = initial
            for _ in 0..<10 {
                quarterRound(&s, 0, 4, 8, 12)
                quarterRound(&s, 1, 5, 9, 13)
                quarterRound(&s, 2, 6, 10, 14)
                quarterRound(&s, 3, 7, 11, 15)
                quarterRound(&s, 0, 5, 10, 15)
                quarterRound(&s, 1, 6, 11, 12)
                quarterRound(&s, 2, 7, 8, 13)
                quarterRound(&s, 3, 4, 9, 14)
            }
            for index in s.indices { s[index] &+= initial[index] }
            return serialize(s)
        }

        static func salsaBlock(key: Data, nonce8: Data,
                               counter: UInt64) -> Data {
            let k = words(key)
            let n = words(nonce8)
            var s: [UInt32] = [
                0x61707865, k[0], k[1], k[2],
                k[3], 0x3320646e, n[0], n[1],
                UInt32(counter & 0xFFFFFFFF), UInt32(counter >> 32),
                0x79622d32, k[4], k[5], k[6],
                k[7], 0x6b206574,
            ]
            let initial = s
            func qr(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
                s[b] ^= (s[a] &+ s[d]) << 7 | (s[a] &+ s[d]) >> 25
                s[c] ^= (s[b] &+ s[a]) << 9 | (s[b] &+ s[a]) >> 23
                s[d] ^= (s[c] &+ s[b]) << 13 | (s[c] &+ s[b]) >> 19
                s[a] ^= (s[d] &+ s[c]) << 18 | (s[d] &+ s[c]) >> 14
            }
            for _ in 0..<10 {
                qr(0, 4, 8, 12); qr(5, 9, 13, 1)
                qr(10, 14, 2, 6); qr(15, 3, 7, 11)
                qr(0, 1, 2, 3); qr(5, 6, 7, 4)
                qr(10, 11, 8, 9); qr(15, 12, 13, 14)
            }
            for index in s.indices { s[index] &+= initial[index] }
            return serialize(s)
        }
    }
}

/// 旧流加密 ByteStream：首包 IV + 加密地址头，后续流式 XOR。
final class ShadowsocksLegacyStream: ByteStream, @unchecked Sendable {
    private let connection: any ByteStream
    private let spec: ShadowsocksLegacy.Spec
    private let key: Data
    private var encryptor: ShadowsocksLegacy.Cipher?
    private var decryptor: ShadowsocksLegacy.Cipher?
    private var recvBuffer = Data()
    private let lock = NSLock()

    init(connection: any ByteStream, spec: ShadowsocksLegacy.Spec,
         key: Data) {
        self.connection = connection
        self.spec = spec
        self.key = key
    }

    func sendInitial(addressHeader: Data) async throws {
        let iv = ProxyRandom.bytes(spec.ivLength)
        let cipher = ShadowsocksLegacy.Cipher(spec: spec, key: key, iv: iv)
        lock.lock(); encryptor = cipher; lock.unlock()
        try await connection.send(
            iv + cipher.process(addressHeader, encrypting: true))
    }

    func send(_ data: Data) async throws {
        lock.lock()
        let cipher = encryptor
        lock.unlock()
        guard let cipher else {
            throw Upstream.UpstreamError.handshakeFailed("ss legacy 未初始化")
        }
        try await connection.send(cipher.process(data, encrypting: true))
    }

    func receive() async throws -> Data? {
        while true {
            lock.lock()
            if decryptor == nil, recvBuffer.count >= spec.ivLength {
                let iv = Data(recvBuffer.prefix(spec.ivLength))
                recvBuffer.removeFirst(spec.ivLength)
                decryptor = ShadowsocksLegacy.Cipher(
                    spec: spec, key: key, iv: iv)
            }
            if let decryptor, !recvBuffer.isEmpty {
                let chunk = recvBuffer
                recvBuffer = Data()
                lock.unlock()
                return decryptor.process(chunk, encrypting: false)
            }
            lock.unlock()
            guard let chunk = try await connection.receive() else {
                return nil
            }
            lock.lock()
            recvBuffer += chunk
            lock.unlock()
        }
    }

    func cancel() { connection.cancel() }
    func closeWrite() async { await connection.closeWrite() }
}
