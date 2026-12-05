import CommonCrypto
import CryptoKit
import Foundation
import Security

// Calculator+ container format v1 — see spec/CONTAINER_FORMAT.md.
// Must stay byte-compatible with android/core (checked by golden vectors).

public enum CalcCoreError: Error, Equatable {
    /// Ciphertext, tag, key or PIN did not verify. Never accompanied by partial plaintext.
    case authentication
    case format(String)
    case invalidArgument(String)
    case random
}

func randomBytes(_ n: Int) throws -> Data {
    var d = Data(count: n)
    let status = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, n, $0.baseAddress!) }
    guard status == errSecSuccess else { throw CalcCoreError.random }
    return d
}

extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }

    /// Zero-based slice copy, independent of this Data's startIndex.
    func bytes(_ off: Int, _ len: Int) -> Data { subdata(in: (startIndex + off)..<(startIndex + off + len)) }

    func u32(_ off: Int) -> UInt32 { bytes(off, 4).reduce(0) { $0 << 8 | UInt32($1) } }

    mutating func appendU32(_ v: UInt32) { append(contentsOf: [UInt8(v >> 24 & 0xff), UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff)]) }

    mutating func zero() { resetBytes(in: startIndex..<endIndex) }
}

public enum Pbkdf2 {
    public static func hmacSha256(password: Data, salt: Data, iterations: Int, keyLength: Int) throws -> Data {
        guard iterations >= 1, keyLength > 0, !password.isEmpty else { throw CalcCoreError.invalidArgument("pbkdf2 params") }
        var out = Data(count: keyLength)
        let status = out.withUnsafeMutableBytes { o in
            password.withUnsafeBytes { p in
                salt.withUnsafeBytes { s in
                    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                                         p.baseAddress!.assumingMemoryBound(to: Int8.self), password.count,
                                         s.baseAddress?.assumingMemoryBound(to: UInt8.self), salt.count,
                                         CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations),
                                         o.baseAddress!.assumingMemoryBound(to: UInt8.self), keyLength)
                }
            }
        }
        guard status == kCCSuccess else { throw CalcCoreError.invalidArgument("pbkdf2 failed: \(status)") }
        return out
    }
}

enum Gcm {
    static func seal(key: Data, nonce: Data, plaintext: Data, aad: Data) throws -> Data {
        guard key.count == 32, nonce.count == 12 else { throw CalcCoreError.invalidArgument("gcm key/nonce size") }
        let box = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: nonce), authenticating: aad)
        return box.ciphertext + box.tag
    }

    static func open(key: Data, nonce: Data, ciphertext: Data, aad: Data) throws -> Data {
        guard ciphertext.count >= 16 else { throw CalcCoreError.authentication }
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                            ciphertext: ciphertext.prefix(ciphertext.count - 16),
                                            tag: ciphertext.suffix(16))
            return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad)
        } catch {
            throw CalcCoreError.authentication
        }
    }
}

/// PIN-protected wrap of the vault DEK (85 bytes).
public struct Keyslot {
    public static let size = 85
    public static let defaultIterations = 250_000
    static let maxIterations: UInt32 = 10_000_000
    static let magic = Data("CPK1".utf8)

    public let bytes: Data
    public var iterations: Int { Int(bytes.u32(5)) }

    /// `pin` is UTF-8 bytes so the caller can zero it afterwards.
    public static func create(pin: Data, dek: Data, iterations: Int = defaultIterations) throws -> Keyslot {
        try create(pin: pin, dek: dek, iterations: iterations, salt: randomBytes(16), nonce: randomBytes(12))
    }

    static func create(pin: Data, dek: Data, iterations: Int, salt: Data, nonce: Data) throws -> Keyslot {
        guard !pin.isEmpty, dek.count == 32, salt.count == 16, nonce.count == 12,
              (1...Int(maxIterations)).contains(iterations) else { throw CalcCoreError.invalidArgument("keyslot params") }
        var header = magic
        header.append(1) // PBKDF2-HMAC-SHA256
        header.appendU32(UInt32(iterations))
        header.append(salt)
        header.append(nonce)
        var kek = try Pbkdf2.hmacSha256(password: pin, salt: salt, iterations: iterations, keyLength: 32)
        defer { kek.zero() }
        return Keyslot(bytes: header + (try Gcm.seal(key: kek, nonce: nonce, plaintext: dek, aad: header)))
    }

    public static func parse(_ data: Data) throws -> Keyslot {
        let d = Data(data)
        guard d.count == size else { throw CalcCoreError.format("keyslot size") }
        guard d.prefix(4) == magic else { throw CalcCoreError.format("keyslot magic") }
        guard d[4] == 1 else { throw CalcCoreError.format("unknown KDF") }
        guard (1...maxIterations).contains(d.u32(5)) else { throw CalcCoreError.format("iterations out of range") }
        return Keyslot(bytes: d)
    }

    /// Caller must zero the returned DEK when locking.
    public func unwrap(pin: Data) throws -> Data {
        guard !pin.isEmpty else { throw CalcCoreError.authentication }
        var kek = try Pbkdf2.hmacSha256(password: pin, salt: bytes.bytes(9, 16), iterations: iterations, keyLength: 32)
        defer { kek.zero() }
        return try Gcm.open(key: kek, nonce: bytes.bytes(25, 12), ciphertext: bytes.bytes(37, 48), aad: bytes.bytes(0, 37))
    }
}

/// A file's key wrapped by the DEK and bound to its fileId (80 bytes). Deleting it crypto-erases the blob.
public struct WrappedFileKey {
    public static let size = 80
    static let magic = Data("CPF1".utf8)

    public let bytes: Data
    public var fileId: Data { bytes.bytes(4, 16) }

    public static func newFile(dek: Data) throws -> (wrapped: WrappedFileKey, fileKey: Data) {
        let fk = try randomBytes(32)
        return (try wrap(dek: dek, fileId: randomBytes(16), fileKey: fk, nonce: randomBytes(12)), fk)
    }

    static func wrap(dek: Data, fileId: Data, fileKey: Data, nonce: Data) throws -> WrappedFileKey {
        guard fileId.count == 16, fileKey.count == 32 else { throw CalcCoreError.invalidArgument("file key params") }
        let header = magic + fileId + nonce
        return WrappedFileKey(bytes: header + (try Gcm.seal(key: dek, nonce: nonce, plaintext: fileKey, aad: header)))
    }

    public static func parse(_ data: Data) throws -> WrappedFileKey {
        let d = Data(data)
        guard d.count == size, d.prefix(4) == magic else { throw CalcCoreError.format("wrapped file key") }
        return WrappedFileKey(bytes: d)
    }

    public func unwrap(dek: Data) throws -> Data {
        try Gcm.open(key: dek, nonce: bytes.bytes(20, 12), ciphertext: bytes.bytes(32, 48), aad: bytes.bytes(0, 32))
    }
}

/// Segmented AES-256-GCM (STREAM construction). Memory use is ~2 segments regardless of file size.
public enum BlobCipher {
    public static let headerSize = 15
    public static let defaultSegmentSize = 1 << 20
    static let segmentRange = 1024...(16 << 20)
    static let magic = Data("CPB1".utf8)

    /// `read(n)` must return exactly n bytes, or fewer only at end of input.
    public static func encrypt(fileKey: Data, segmentSize: Int = defaultSegmentSize,
                               read: (Int) throws -> Data, write: (Data) throws -> Void) throws {
        try encrypt(fileKey: fileKey, segmentSize: segmentSize, noncePrefix: randomBytes(7), read: read, write: write)
    }

    static func encrypt(fileKey: Data, segmentSize: Int, noncePrefix: Data,
                        read: (Int) throws -> Data, write: (Data) throws -> Void) throws {
        guard fileKey.count == 32, segmentRange.contains(segmentSize), noncePrefix.count == 7 else {
            throw CalcCoreError.invalidArgument("blob params")
        }
        var header = magic
        header.appendU32(UInt32(segmentSize))
        header.append(noncePrefix)
        try write(header)
        var cur = try read(segmentSize)
        var index: UInt32 = 0
        while true {
            var next = Data()
            var last = cur.count < segmentSize
            if !last { next = try read(segmentSize); last = next.isEmpty }
            try write(Gcm.seal(key: fileKey, nonce: nonce(noncePrefix, index, last), plaintext: cur, aad: header))
            cur.zero()
            if last { break }
            cur = next
            index += 1
        }
    }

    /// Emits plaintext as each segment verifies. If this throws, discard everything already written.
    public static func decrypt(fileKey: Data, read: (Int) throws -> Data, write: (Data) throws -> Void) throws {
        let header = try read(headerSize)
        guard header.count == headerSize else { throw CalcCoreError.format("blob shorter than header") }
        guard header.prefix(4) == magic else { throw CalcCoreError.format("blob magic") }
        let segmentSize = Int(header.u32(4))
        guard segmentRange.contains(segmentSize) else { throw CalcCoreError.format("segment size out of range") }
        let chunk = segmentSize + 16
        let prefix = header.bytes(8, 7)
        var cur = try read(chunk)
        var index: UInt32 = 0
        while true {
            var next = Data()
            var last = cur.count < chunk
            if !last { next = try read(chunk); last = next.isEmpty }
            var pt = try Gcm.open(key: fileKey, nonce: nonce(prefix, index, last), ciphertext: cur, aad: header)
            try write(pt)
            pt.zero()
            if last { break }
            cur = next
            guard index < UInt32.max else { throw CalcCoreError.format("too many segments") }
            index += 1
        }
    }

    public static func encryptBytes(fileKey: Data, plaintext: Data, segmentSize: Int = defaultSegmentSize) throws -> Data {
        try encryptBytes(fileKey: fileKey, plaintext: plaintext, segmentSize: segmentSize, noncePrefix: randomBytes(7))
    }

    static func encryptBytes(fileKey: Data, plaintext: Data, segmentSize: Int, noncePrefix: Data) throws -> Data {
        var out = Data()
        var reader = DataReader(plaintext)
        try encrypt(fileKey: fileKey, segmentSize: segmentSize, noncePrefix: noncePrefix, read: { reader.read($0) }, write: { out.append($0) })
        return out
    }

    /// Returns plaintext only if the whole blob verifies.
    public static func decryptToBytes(fileKey: Data, blob: Data) throws -> Data {
        var out = Data()
        var reader = DataReader(blob)
        do {
            try decrypt(fileKey: fileKey, read: { reader.read($0) }, write: { out.append($0) })
        } catch {
            out.zero()
            throw error
        }
        return out
    }

    public static func encryptFile(fileKey: Data, from src: URL, to dst: URL, segmentSize: Int = defaultSegmentSize) throws {
        try withFiles(src, dst) { r, w in try encrypt(fileKey: fileKey, segmentSize: segmentSize, read: r, write: w) }
    }

    /// Writes to `dst` only on full success (temp file + atomic rename).
    public static func decryptFile(fileKey: Data, from src: URL, to dst: URL) throws {
        try withFiles(src, dst) { r, w in try decrypt(fileKey: fileKey, read: r, write: w) }
    }

    private static func withFiles(_ src: URL, _ dst: URL,
                                  _ body: (_ read: (Int) throws -> Data, _ write: (Data) throws -> Void) throws -> Void) throws {
        let tmp = dst.deletingLastPathComponent().appendingPathComponent(".\(UUID().uuidString).part")
        guard FileManager.default.createFile(atPath: tmp.path, contents: nil,
                                             attributes: [.protectionKey: FileProtectionType.complete]) else {
            throw CalcCoreError.invalidArgument("cannot create \(tmp.lastPathComponent)")
        }
        do {
            let input = try FileHandle(forReadingFrom: src)
            defer { try? input.close() }
            let output = try FileHandle(forWritingTo: tmp)
            defer { try? output.close() }
            try body({ n in
                var d = Data()
                while d.count < n, let more = try input.read(upToCount: n - d.count), !more.isEmpty { d.append(more) }
                return d
            }, { try output.write(contentsOf: $0) })
            try output.synchronize()
            _ = try? FileManager.default.removeItem(at: dst)
            try FileManager.default.moveItem(at: tmp, to: dst)
        } catch {
            try? FileManager.default.removeItem(at: tmp)
            throw error
        }
    }

    private static func nonce(_ prefix: Data, _ index: UInt32, _ last: Bool) -> Data {
        var n = prefix
        n.appendU32(index)
        n.append(last ? 1 : 0)
        return n
    }
}

struct DataReader {
    private let data: Data
    private var pos = 0
    init(_ data: Data) { self.data = Data(data) }
    mutating func read(_ n: Int) -> Data {
        let k = min(n, data.count - pos)
        defer { pos += k }
        return data.bytes(pos, k)
    }
}

public enum SlotKind { case real, decoy }

public struct UnlockResult {
    public let kind: SlotKind
    public let dek: Data
}

public enum Unlocker {
    /// Always derives against both slots so timing does not reveal which (if any) matched.
    public static func unlock(pin: Data, real: Keyslot, decoy: Keyslot, onDerive: () -> Void = {}) -> UnlockResult? {
        onDerive()
        let r = try? real.unwrap(pin: pin)
        onDerive()
        var d = try? decoy.unwrap(pin: pin)
        if let r { d?.zero(); return UnlockResult(kind: .real, dek: r) }
        if let d { return UnlockResult(kind: .decoy, dek: d) }
        return nil
    }

    /// With no decoy PIN, the decoy slot is sealed under a random 32-digit PIN that is discarded.
    public static func setup(realPin: Data, decoyPin: Data?, iterations: Int = Keyslot.defaultIterations) throws
        -> (real: Keyslot, decoy: Keyslot, realDek: Data, decoyDek: Data) {
        if let decoyPin, decoyPin == realPin { throw CalcCoreError.invalidArgument("decoy PIN must differ") }
        var throwaway = try decoyPin ?? Data(randomBytes(32).map { UInt8(ascii: "0") + $0 % 10 })
        defer { if decoyPin == nil { throwaway.zero() } }
        let realDek = try randomBytes(32), decoyDek = try randomBytes(32)
        return (try Keyslot.create(pin: realPin, dek: realDek, iterations: iterations),
                try Keyslot.create(pin: throwaway, dek: decoyDek, iterations: iterations),
                realDek, decoyDek)
    }
}

/// Failed-PIN backoff. Wipe is opt-in and never before 10 failures.
public struct LockoutPolicy {
    public let wipeAfterFailures: Int?

    public init(wipeAfterFailures: Int? = nil) throws {
        if let n = wipeAfterFailures, n < 10 { throw CalcCoreError.invalidArgument("wipe threshold must be >= 10") }
        self.wipeAfterFailures = wipeAfterFailures
    }

    public func delaySeconds(afterFailures f: Int) -> Int {
        switch f {
        case ..<5: return 0
        case 5: return 30
        case 6: return 60
        case 7: return 300
        case 8: return 900
        default: return 3600
        }
    }

    public func shouldWipe(afterFailures f: Int) -> Bool { wipeAfterFailures.map { f >= $0 } ?? false }
}
