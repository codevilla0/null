# Calculator+ container format — v1

Normative spec shared by the Android (`android/core`) and iOS (`ios/CalcCore`) implementations.
Both must produce byte-identical output for the golden vectors in [`vectors/v1.json`](vectors/v1.json).

All integers are **unsigned big-endian**. AES-GCM always uses a 256-bit key, 96-bit nonce, 128-bit tag.

## Key hierarchy

```
PIN ──PBKDF2-HMAC-SHA256(salt, iterations)──► KEK (32 B)
                                               │ AES-GCM wrap
                                               ▼
                        DEK (32 B random) ◄── Keyslot (85 B, stored on disk)
                          │ AES-GCM wrap (per file)
                          ▼
         FileKey (32 B random) ◄── WrappedFileKey (80 B, stored in SQLCipher row)
                          │ segmented AES-GCM
                          ▼
                   Blob  (*.bin on disk)
```

- The DEK only exists unwrapped in RAM while the vault is unlocked.
- Platform hardware keys (Android Keystore / iOS Secure Enclave) add an **optional second wrap** of the DEK
  for biometric unlock. That wrap is platform-local and not part of this format. The PIN keyslot is always the
  recovery path, so biometric re-enrollment never destroys data.
- **Deleting a file = deleting its WrappedFileKey row** (crypto-erase), then unlinking the blob.
  Overwriting blobs is not performed; it is ineffective on flash storage.

## Keyslot (85 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `CPK1` (ASCII) |
| 4 | 1 | KDF id — `0x01` = PBKDF2-HMAC-SHA256 |
| 5 | 4 | iterations (1 … 10 000 000; new slots use ≥ 250 000) |
| 9 | 16 | salt (random) |
| 25 | 12 | nonce (random) |
| 37 | 48 | AES-GCM(KEK, nonce, DEK, aad = bytes[0..37)) → 32 B ciphertext ‖ 16 B tag |

- Password input to PBKDF2 = UTF-8 bytes of the PIN. Output length 32.
- A vault always stores **two** keyslots: `real` and `decoy`. If the user never sets a decoy PIN, the decoy
  slot wraps a random DEK under a random 32-digit PIN that is immediately forgotten. Unlock always derives
  against both slots so timing does not reveal which one matched.

## WrappedFileKey (80 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `CPF1` |
| 4 | 16 | fileId (random; also the blob's file name, hex-encoded, `.bin`) |
| 20 | 12 | nonce (random) |
| 32 | 48 | AES-GCM(DEK, nonce, FileKey, aad = bytes[0..32)) |

## Blob

Header (15 bytes, also the AAD of every segment):

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `CPB1` |
| 4 | 4 | segmentSize — plaintext bytes per segment (1 024 … 16 777 216; default 1 048 576) |
| 8 | 7 | noncePrefix (random) |

Then one or more segments. Segment *i* (0-based):

```
nonce_i = noncePrefix (7) ‖ u32(i) (4) ‖ lastFlag (1: 0x01 for the final segment, else 0x00)
ct_i    = AES-GCM(FileKey, nonce_i, plaintext_i, aad = header)   // len(plaintext_i) + 16
```

- Every segment except the last carries exactly `segmentSize` plaintext bytes.
- The last segment carries 0 … `segmentSize` bytes. An empty file is one empty last segment (16 bytes of tag).
  A file whose length is an exact non-zero multiple of `segmentSize` has **no** trailing empty segment.
- Readers read `segmentSize + 16` byte chunks; a chunk is the last one iff the stream ends after it.
  This, plus the index and last-flag in the nonce, makes truncation, reordering, duplication and
  appended data fail authentication.
- A streaming reader that throws mid-way may already have emitted earlier, authenticated segments; callers
  must write to a temporary location and discard it on failure. `decryptToBytes` returns nothing unless the
  whole blob verifies.

## Versioning

Any change to layout or algorithms bumps the magic (`CPK2`, `CPB2`, …). Readers reject unknown magics.

## Platform at-rest seal (optional outer layer, not part of the shared vectors)

On Android, vaults created by 1.0.5+ wrap `slots.bin`, `index.a.bin` and `index.b.bin` in one
more layer before writing them (`plus.calc.core.AtRestSeal`, implemented by
`HardwareAtRestSeal`):

```
"CPW1" (4) ‖ generation u32 BE (4) ‖ IV (12) ‖ AES-256-GCM ciphertext ‖ tag (16)
AAD = the first 8 bytes ‖ UTF-8 file name
```

The key for each (file, generation) is a non-exportable Android Keystore key. Every write uses
generation + 1, and once the new file is durable all lower generations for that file are deleted,
so older copies of the file can't be decrypted. The inner bytes are exactly the v1 structures above,
so the golden vectors are unchanged. Such vaults are marked by `<vaultdir>.hw.v1` next to the vault
directory, and their PINs are also run through a Keystore HMAC first (`HardwarePinKey`); both are
device-bound, so these vaults can't be moved to another phone. An iOS port would use Secure
Enclave or Keychain keys in the same way.
