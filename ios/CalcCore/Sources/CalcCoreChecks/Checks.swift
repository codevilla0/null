import CryptoKit
import Foundation
@testable import CalcCore

private func hex(_ s: String) -> Data {
    var d = Data(capacity: s.count / 2)
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        d.append(UInt8(s[i..<j], radix: 16)!)
        i = j
    }
    return d
}

private func pin(_ s: String) -> Data { Data(s.utf8) }

private func flipped(_ d: Data, _ i: Int, _ mask: UInt8 = 0x80) -> Data {
    var c = d
    c[c.startIndex + i] ^= mask
    return c
}

/// T-XPLAT-1: same file the Kotlin suite checks. Both must agree byte-for-byte.
struct GoldenVectorTests {
    private let json: [String: Any]

    init() throws {
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { url.deleteLastPathComponent() }
        url.appendPathComponent("spec/vectors/v1.json")
        json = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
    }

    private func cases(_ k: String) -> [[String: Any]] { json[k] as! [[String: Any]] }

    func testPbkdf2() throws {
        for c in cases("pbkdf2") {
            let dk = try Pbkdf2.hmacSha256(password: hex(c["password"] as! String), salt: hex(c["salt"] as! String),
                                           iterations: c["iterations"] as! Int, keyLength: c["dkLen"] as! Int)
            try expect(dk.hex == c["dk"] as! String)
        }
    }

    func testKeyslots() throws {
        for c in cases("keyslot") {
            let p = pin(c["pin"] as! String)
            let slot = try Keyslot.create(pin: p, dek: hex(c["dek"] as! String), iterations: c["iterations"] as! Int,
                                          salt: hex(c["salt"] as! String), nonce: hex(c["nonce"] as! String))
            try expect(slot.bytes.hex == c["keyslot"] as! String)
            try expect(try Keyslot.parse(hex(c["keyslot"] as! String)).unwrap(pin: p) == hex(c["dek"] as! String))
        }
    }

    func testFileKeys() throws {
        for c in cases("fileKey") {
            let dek = hex(c["dek"] as! String)
            let w = try WrappedFileKey.wrap(dek: dek, fileId: hex(c["fileId"] as! String),
                                            fileKey: hex(c["fileKey"] as! String), nonce: hex(c["nonce"] as! String))
            try expect(w.bytes.hex == c["wrapped"] as! String)
            try expect(try WrappedFileKey.parse(hex(c["wrapped"] as! String)).unwrap(dek: dek) == hex(c["fileKey"] as! String))
        }
    }

    func testBlobs() throws {
        for c in cases("blob") {
            let fk = hex(c["fileKey"] as! String)
            let pt = hex(c["plaintext"] as! String)
            let ct = try BlobCipher.encryptBytes(fileKey: fk, plaintext: pt, segmentSize: c["segmentSize"] as! Int,
                                                 noncePrefix: hex(c["noncePrefix"] as! String))
            try expect(ct.hex == c["blob"] as! String)
            try expect(try BlobCipher.decryptToBytes(fileKey: fk, blob: hex(c["blob"] as! String)) == pt)
        }
    }
}

struct KeyslotTests {
    let dek = Data((0..<32).map { UInt8($0) })

    func testRoundTripWrongPinAndTamper() throws {
        let slot = try Keyslot.create(pin: pin("482916"), dek: dek, iterations: 1_000)
        try expect(slot.bytes.count == Keyslot.size)
        try expect(try slot.unwrap(pin: pin("482916")) == dek)
        expectThrows(.authentication) { try slot.unwrap(pin: pin("482917")) }
        for i in 0..<Keyslot.size {
            expectThrows { try Keyslot.parse(flipped(slot.bytes, i, 0x01)).unwrap(pin: pin("482916")) }
        }
    }

    func testParseRejectsMalformed() throws {
        let good = try Keyslot.create(pin: pin("1"), dek: dek, iterations: 1_000).bytes
        expectThrows { try Keyslot.parse(good.prefix(84)) }
        var zeroIters = good; zeroIters.replaceSubrange(5..<9, with: [0, 0, 0, 0])
        expectThrows { try Keyslot.parse(zeroIters) }
        try expect(Keyslot.defaultIterations == 250_000)
    }
}

struct BlobCipherTests {
    let key = Data((0..<32).map { UInt8(($0 * 7) & 0xff) })
    let seg = 1024

    func testRoundTripBoundarySizes() throws {
        for n in [0, 1, seg - 1, seg, seg + 1, 2 * seg, 3 * seg + 17] {
            let pt = Data((0..<n).map { UInt8(($0 * 13 + n) & 0xff) })
            let ct = try BlobCipher.encryptBytes(fileKey: key, plaintext: pt, segmentSize: seg)
            let segments = n == 0 ? 1 : (n + seg - 1) / seg
            try expect(ct.count == BlobCipher.headerSize + n + 16 * segments, "n=\(n)")
            try expect(try BlobCipher.decryptToBytes(fileKey: key, blob: ct) == pt, "n=\(n)")
        }
    }

    func testFreshNoncePrefix() throws {
        let a = try BlobCipher.encryptBytes(fileKey: key, plaintext: Data(count: 10), segmentSize: seg)
        let b = try BlobCipher.encryptBytes(fileKey: key, plaintext: Data(count: 10), segmentSize: seg)
        try expect(a != b)
    }

    func testEveryBitFlipRejected() throws {
        let ct = try BlobCipher.encryptBytes(fileKey: key, plaintext: Data(count: 2 * seg + 5), segmentSize: seg)
        for i in 0..<ct.count {
            expectThrows { try BlobCipher.decryptToBytes(fileKey: key, blob: flipped(ct, i)) }
        }
    }

    func testTruncationReorderAppend() throws {
        let ct = try BlobCipher.encryptBytes(fileKey: key, plaintext: Data(repeating: 5, count: 3 * seg), segmentSize: seg)
        let h = BlobCipher.headerSize, c = seg + 16
        func s(_ i: Int) -> Data { ct.subdata(in: (h + i * c)..<(h + (i + 1) * c)) }
        let header = ct.prefix(h)
        let reordered: Data = header + s(1) + s(0) + s(2)
        let duplicated: Data = header + s(0) + s(0) + s(1) + s(2)
        let appendedByte: Data = ct + Data([0])
        let appendedSegment: Data = ct + s(2)
        let cases: [Data] = [ct.prefix(h + c), ct.prefix(h + 2 * c), reordered, duplicated, appendedByte, appendedSegment]
        for bad in cases {
            expectThrows(.authentication) { try BlobCipher.decryptToBytes(fileKey: key, blob: Data(bad)) }
        }
    }

    func testHeaderValidation() throws {
        let ct = try BlobCipher.encryptBytes(fileKey: key, plaintext: Data(count: 10), segmentSize: seg)
        expectThrows { try BlobCipher.decryptToBytes(fileKey: key, blob: ct.prefix(14)) }
        var small = ct; small.replaceSubrange(4..<8, with: [0, 0, 0x03, 0xff])
        expectThrows { try BlobCipher.decryptToBytes(fileKey: key, blob: small) }
        expectThrows { try BlobCipher.encryptBytes(fileKey: key, plaintext: Data(count: 1), segmentSize: 512) }
    }

    /// T-CRY-1: file-to-file streaming; memory stays at ~2 segments.
    func testStreamsFiles() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let src = dir.appendingPathComponent("in"), enc = dir.appendingPathComponent("enc"), out = dir.appendingPathComponent("out")
        let size = 64 * 1024 * 1024 + 123
        var pt = Data(count: size)
        pt.withUnsafeMutableBytes { b in for i in 0..<size { b[i] = UInt8(truncatingIfNeeded: i &* 31 >> 3) } }
        try pt.write(to: src)
        try BlobCipher.encryptFile(fileKey: key, from: src, to: enc)
        try BlobCipher.decryptFile(fileKey: key, from: enc, to: out)
        try expect(SHA256.hash(data: try Data(contentsOf: out)) == SHA256.hash(data: pt))
    }
}

struct VaultLogicTests {
    func testUnlockerRoutesAndAlwaysDerivesTwice() throws {
        let real = try Keyslot.create(pin: pin("2468"), dek: Data(repeating: 1, count: 32), iterations: 1_000)
        let decoy = try Keyslot.create(pin: pin("1357"), dek: Data(repeating: 2, count: 32), iterations: 1_000)
        var calls = 0
        try expect(Unlocker.unlock(pin: pin("2468"), real: real, decoy: decoy) { calls += 1 }?.kind == .real)
        try expect(calls == 2)
        try expect(Unlocker.unlock(pin: pin("1357"), real: real, decoy: decoy)?.dek == Data(repeating: 2, count: 32))
        calls = 0
        try expect(Unlocker.unlock(pin: pin("0000"), real: real, decoy: decoy) { calls += 1 } == nil)
        try expect(calls == 2)
    }

    func testSetup() throws {
        expectThrows { try Unlocker.setup(realPin: pin("1"), decoyPin: pin("1"), iterations: 1_000) }
        let s = try Unlocker.setup(realPin: pin("2468"), decoyPin: nil, iterations: 1_000)
        try expect(Unlocker.unlock(pin: pin("2468"), real: s.real, decoy: s.decoy)?.kind == .real)
        try expect(Unlocker.unlock(pin: pin("0000"), real: s.real, decoy: s.decoy) == nil)
    }

    func testWrappedFileKeyBoundToId() throws {
        let dek = Data(repeating: 9, count: 32)
        let f = try WrappedFileKey.newFile(dek: dek)
        try expect(try f.wrapped.unwrap(dek: dek) == f.fileKey)
        expectThrows { try WrappedFileKey.parse(flipped(f.wrapped.bytes, 4, 1)).unwrap(dek: dek) }
    }

    func testLockout() throws {
        let p = try LockoutPolicy()
        try expect((0...9).map(p.delaySeconds(afterFailures:)) == [0, 0, 0, 0, 0, 30, 60, 300, 900, 3600])
        try expect(!p.shouldWipe(afterFailures: 1_000))
        expectThrows { try LockoutPolicy(wipeAfterFailures: 3) }
        try expect(try LockoutPolicy(wipeAfterFailures: 10).shouldWipe(afterFailures: 10))
    }
}

// MARK: - minimal harness (Command Line Tools ship neither XCTest nor the swift-testing macro plugin)

nonisolated(unsafe) var failures = 0
nonisolated(unsafe) var checks = 0
struct Failed: Error {}

func expect(_ ok: @autoclosure () throws -> Bool, _ msg: String = "", line: Int = #line) throws {
    checks += 1
    if try !ok() { failures += 1; print("  ✘ line \(line) \(msg)") }
}

func expectThrows(_ expected: CalcCoreError? = nil, line: Int = #line, _ body: () throws -> Any?) {
    checks += 1
    do { _ = try body(); failures += 1; print("  ✘ line \(line): expected throw") }
    catch let e as CalcCoreError where expected != nil && e != expected { failures += 1; print("  ✘ line \(line): threw \(e)") }
    catch {}
}

func run(_ name: String, _ body: () throws -> Void) {
    let before = failures
    let t = Date()
    do { try body() } catch { failures += 1; print("  ✘ unexpected error: \(error)") }
    print("\(failures == before ? "✔" : "✘") \(name) (\(String(format: "%.2f", Date().timeIntervalSince(t)))s)")
}

let g = try GoldenVectorTests()
run("golden.pbkdf2", g.testPbkdf2)
run("golden.keyslot", g.testKeyslots)
run("golden.fileKey", g.testFileKeys)
run("golden.blob", g.testBlobs)
let k = KeyslotTests()
run("keyslot.roundTripWrongPinAndTamper", k.testRoundTripWrongPinAndTamper)
run("keyslot.parseRejectsMalformed", k.testParseRejectsMalformed)
let b = BlobCipherTests()
run("blob.roundTripBoundarySizes", b.testRoundTripBoundarySizes)
run("blob.freshNoncePrefix", b.testFreshNoncePrefix)
run("blob.everyBitFlipRejected", b.testEveryBitFlipRejected)
run("blob.truncationReorderAppend", b.testTruncationReorderAppend)
run("blob.headerValidation", b.testHeaderValidation)
run("blob.streamsFiles", b.testStreamsFiles)
let v = VaultLogicTests()
run("vault.unlockerRoutesAndAlwaysDerivesTwice", v.testUnlockerRoutesAndAlwaysDerivesTwice)
run("vault.setup", v.testSetup)
run("vault.wrappedFileKeyBoundToId", v.testWrappedFileKeyBoundToId)
run("vault.lockout", v.testLockout)
print("\(checks) checks, \(failures) failed")
exit(failures == 0 ? 0 : 1)
