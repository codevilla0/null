# ADR-001: Where and how to build the offline encrypted camera vault ("Calculator+")

**Status:** Proposed
**Date:** 2026-10-14
**Deciders:** Product owner, mobile lead, security reviewer
**Source:** `Vault-Prd-Document.html` (25-step PRD)

## Context

The PRD describes an offline vault for photos and files. The main requirements are:

- No network access (`INTERNET` removed).
- A launcher identity that looks like a calculator.
- Encryption: PBKDF2 key derivation with AES-256-GCM, and a hardware-backed key.
- An in-app camera that never writes to MediaStore or DCIM.
- A decoy vault, panic lock, secure delete, and offline export only.
- Android and iOS.

This repo (LiveSync AI) is a **Capacitor + React** expense tracker. Its manifest **requires** what the vault forbids:

| Vault PRD requires | LiveSync today ([AndroidManifest.xml](../android/app/src/main/AndroidManifest.xml)) |
|---|---|
| No `INTERNET` | `INTERNET` and `ACCESS_NETWORK_STATE` (Supabase, Drive backup, AI) |
| `allowBackup=false` | `allowBackup="true"` (line 5) |
| No `READ_MEDIA_*` | `READ_MEDIA_IMAGES` and `READ_EXTERNAL_STORAGE` |
| Decrypted bytes never reach a cache | All UI is a WebView. It caches images, and blob/base64 data sits in the renderer process |

## Decision

**Build the vault as a separate native app in its own repo: Kotlin + CameraX on Android, Swift + AVFoundation on iOS.** Do not add it to LiveSync, and do not build it on Capacitor.

Before anyone builds from the PRD, it needs **seven corrections** (listed in the next section). Without them, the "copy any step into an AI builder" approach will produce an app that looks secure but either loses user data or leaks it.

## PRD corrections (must fix before implementation)

| # | PRD says | Problem | Fix |
|---|---|---|---|
| 1 | "Combine hardware key + salt via HKDF"; "key never stored, only in RAM" | A Keystore or Secure Enclave key cannot be exported, so it cannot be fed into HKDF. And "only in RAM" means you cannot decrypt after a restart. | **Key hierarchy:** generate a random 256-bit DEK. Wrap it with **(a)** a KEK derived from the PIN (Argon2id, or PBKDF2-SHA256 at ≥250k iterations) **and** **(b)** a Keystore/Keychain wrapping key. Store only the wrapped DEK. Keep the unwrapped DEK in RAM only while the vault is unlocked. |
| 2 | "iOS Secure Enclave for master key" (AES) | The Secure Enclave only holds P-256 EC keys. It cannot hold an AES key. | Use an SE P-256 key to wrap the DEK with ECIES (`SecKeyCreateEncryptedData`, `eciesEncryptionCofactorX963SHA256AESGCM`). An alternative is a Keychain item with `WhenPasscodeSetThisDeviceOnly`. |
| 3 | "Invalidated on biometric enrollment change" | If the Keystore key is the only path to the DEK, enrolling a new fingerprint **destroys every file**. | The PIN-KEK path (fix #1) is the recovery path. Biometrics should only be a convenience wrapper. |
| 4 | "Every file gets 12-byte IV + AES-GCM" (encrypted in RAM) | One-shot GCM on a 1–4 GB video runs out of memory. There is also no integrity per chunk. | Use **Tink `StreamingAead`** (AES-256-GCM-HKDF, 1 MB segments) on Android, and the same segment format implemented with CryptoKit on iOS. Keep one container format spec for both platforms. |
| 5 | "Secure delete overwrites 3x" | On flash storage (FTL wear-levelling, f2fs/ext4 journalling, file-based encryption) overwriting does not reach the old physical blocks. This is security theatre and it wears the flash. | **Crypto-erase:** each file gets its own wrapped file key in SQLCipher. Deleting the file deletes that key row, then the blob. To wipe the whole vault, destroy the DEK. |
| 6 | "Decoy vault: PIN `0000`" | A decoy PIN that is published is useless, because an attacker will just try it first. | The user **chooses** the decoy PIN. Both vaults use the same storage layout (pad the DB and blob counts) so they cannot be told apart by size. |
| 7 | "3x wrong PIN → wipe" | Someone fumbling with the phone, or a child, destroys real data. | Use an exponential lockout. Make wipe-on-failure **opt-in** with a configurable N, defaulting to off. |

Smaller fixes:

- **CameraX has no `MEMORY_ONLY` mode.** Use `takePicture(executor, OnImageCapturedCallback)`, which hands you an `ImageProxy` in memory. Never use the `OutputFileOptions` overload. `CAPTURE_MODE_MINIMIZE_LATENCY` is unrelated to where the image is stored. Video has no memory-only path: `Recorder` writes to a file. Write it to `noBackupFilesDir`, stream-encrypt it right away, then crypto-delete the plaintext. Document this as a residual risk.
- **`androidx.security:security-crypto` (EncryptedSharedPreferences) is deprecated.** Use Tink plus DataStore instead.
- **`allowBackup=false` is not enough on Android 12+.** Also add `android:dataExtractionRules` and exclude everything, both for cloud backup and for device-to-device transfer.
- **`.nomedia` does nothing inside `filesDir`,** because MediaStore never scans it. It is harmless, but it is not a defence.
- **"Wipe RAM" on JVM/ARC is best effort.** `String`s are immutable and the GC copies objects. Keep secrets in `ByteArray`/`CharArray` and call `fill(0)`. Decode thumbnails into reused `Bitmap`s and call `recycle()`. Never put the PIN in a `String`. On iOS, use `Data` with `resetBytes` and `SymmetricKey` scoped to the session.
- **iOS has no `INTERNET` permission.** You prove the app is offline by linking no networking code, using no ATS exceptions, and declaring "Data Not Collected". Back this up with the network test (T-NET-2 below).
- **Text input:** set `imeOptions="flagNoPersonalizedLearning"` and `inputType=numberPassword` so the keyboard does not learn from what the user types.
- **Store policy:** calculator-disguised vaults are allowed on Play and the App Store *only if* the calculator works fully. Disclose the hidden vault in the App Review notes (Apple guideline 2.3.1). Do not use a fake system-app name or icon.

## Options considered

### Option A: Add a vault module to LiveSync AI
| Dimension | Assessment |
|---|---|
| Complexity | Medium |
| Cost | Low (reuses the app) |
| Security | **Fails principle #1.** `INTERNET` must stay for Supabase, Drive, and AI. |
| Team familiarity | High (React/Capacitor) |

**Pros:** one app, reuses auth and UI. **Cons:** breaks the zero-network guarantee and the calculator disguise. Decrypted images would be rendered in a WebView. It also adds media permissions to a finance app. **Rejected.**

### Option B: Separate Capacitor app with native crypto and camera plugins
| Dimension | Assessment |
|---|---|
| Complexity | Medium–High (a custom plugin for every sensitive path) |
| Cost | Medium |
| Security | Weak where it matters most. Every gallery render moves plaintext into the WebView process and its caches. |
| Team familiarity | High |

**Pros:** one UI codebase, `INTERNET` can be removed (local assets still load). **Cons:** the gallery and viewer must show decrypted pixels, so they would have to be native views anyway. That leaves only settings screens in the WebView, which is little benefit for a bridge to maintain.

### Option C: Native apps (Kotlin/Compose + Swift/SwiftUI) sharing one container spec ✅
| Dimension | Assessment |
|---|---|
| Complexity | High (two codebases) |
| Cost | Highest at first. The app has a small surface (around 8 screens). |
| Security | Strongest. Every plaintext buffer is under our control. |
| Team familiarity | Lower. Needs Kotlin and Swift skills, or an AI builder plus careful review. |

**Pros:** direct access to Keystore, StrongBox, the Secure Enclave, CameraX memory capture, FLAG_SECURE, and `isExcludedFromBackup`. **Cons:** two implementations of the format. Mitigate with shared golden test vectors (see T-XPLAT).

*Option C′, Kotlin Multiplatform for the crypto and format core:* worth revisiting once the format is stable. It is not a v1 blocker.

## Trade-off analysis
The security goal is that plaintext never leaves controlled memory. A WebView is a second, opaque process with its own caches, so Options A and B cannot meet that goal at any price. Option C costs more engineering, but the app is small. Most of the risk is in about 2k lines of crypto and storage code, which the test strategy below concentrates on.

## Consequences
- **Easier:** an honest "zero network" claim (`aapt dump permissions` shows no `INTERNET`), store privacy labels, and threat-model reviews.
- **Harder:** keeping the two platforms on the same format. There is no cloud recovery: **a forgotten PIN with no `.svault` export means the data is gone forever.** The onboarding must say this plainly.
- **Revisit:** KMP core, Argon2id in place of PBKDF2 (libsodium), and whether video capture needs a native encrypted muxer.

## Action items
1. [ ] Amend the PRD with corrections #1–#7.
2. [ ] Write `CONTAINER_FORMAT.md` covering the header, version, KDF params, wrapped DEK, and streaming segment layout. Add golden vectors.
3. [ ] Create a new repo `calculator-plus` with `android/` and `ios/`, and **no shared code with LiveSync**.
4. [ ] Build the crypto core with the full unit and vector suite first (TDD), before any UI.
5. [ ] Camera, gallery, decoy, lock, export.
6. [ ] Run the zero-visibility device matrix (below) before every release.

---

# Test strategy

## Pyramid and coverage targets

| Layer | Scope | Target |
|---|---|---|
| Unit (JVM / XCTest) | KDF, key wrap/unwrap, streaming AEAD, container parser, PIN lockout, decoy routing | **≥95% line + 100% branch** on `crypto/` and `format/` |
| Property / fuzz | Container parser, segment decrypt | 10⁶ random/mutated inputs. Must never crash, and must reject every tampered input. |
| Cross-platform vectors | Android encrypts → iOS decrypts, and the reverse | Every format version |
| Instrumented (device) | Keystore/SE behaviour, CameraX callback, SQLCipher, lifecycle lock | Every security property in the PRD's acceptance criteria |
| Zero-visibility E2E | Real devices, real third-party apps | Release gate (manual + scripted) |
| Static / build | Manifest, entitlements, dependencies, logs | CI on every PR |

Skip: Compose/SwiftUI layout snapshots of the calculator, and trivial view models.

## 1. Crypto and format (unit + property)

| ID | Test | Expect |
|---|---|---|
| T-CRY-1 | Encrypt → decrypt round-trip at 0 B, 1 B, 1 MB−1, 1 MB, 1 MB+1, 2 GB (streamed) | Byte-identical. Memory stays below 64 MB on the 2 GB case. |
| T-CRY-2 | Flip any single bit in the header, IV, ciphertext, tag, or segment index | `AEADBadTagException` or `CryptoKitError.authenticationFailure`. No partial plaintext is returned. |
| T-CRY-3 | Truncate the last segment, or reorder or duplicate segments | Rejected (streaming AEAD final-segment flag) |
| T-CRY-4 | Encrypt the same plaintext twice | Different IVs and ciphertexts. 10⁵ IVs, no collisions. |
| T-CRY-5 | Wrong PIN | Unwrap fails. The time does not depend on how close the PIN was (constant-time compare). |
| T-CRY-6 | KDF parameters are read from the header, not hard-coded | A file written with old iterations still opens after the default changes |
| T-CRY-7 | Simulated biometric re-enrollment (Keystore key invalidated) | The PIN path still unwraps the DEK. **No data loss.** (Covers correction #3.) |
| T-CRY-8 | Crypto-erase: delete the file key, then try to decrypt the blob | Fails. No key row remains in SQLCipher. |
| T-XPLAT-1 | Golden vectors: fixed PIN, salt, and DEK give a known `.svault` | Both platforms produce and accept identical bytes |

## 2. Vault logic (unit)

- **Decoy (T-DEC):** PIN1 opens the real DB and PIN2 opens the decoy DB. Unknown PINs count toward the lockout. The real and decoy DB file sizes stay in the same padding bucket. Neither PIN can be told apart in the UI, in timing (±50 ms), or in the files touched.
- **Lockout (T-LOCK):** the backoff schedule is followed. Wipe happens only when the user has opted in. The counter survives process death and reboot, because it is stored in encrypted prefs and not in memory.
- **Auto-lock:** `onPause`/`sceneWillResignActive` zeroes the DEK reference. A test hook confirms the key array is all zeros. Coming back requires the PIN.

## 3. Instrumented (real device, CI emulator + Firebase Test Lab / XCUITest)

| ID | Test | How |
|---|---|---|
| T-CAM-1 | Capture uses only the in-memory callback | Snapshot `MediaStore.Images` count, the DCIM listing, and `cacheDir`, then capture 10 photos and compare. **Delta must be 0** everywhere except encrypted `.bin` files in `filesDir`. |
| T-CAM-2 | No plaintext JPEG on disk | After capture, scan all app dirs for magic bytes `FFD8FF`, `ftyp`, and `89504E47`. Expect zero hits. |
| T-CAM-3 | Video temp file | After recording stops, the plaintext temp file is gone within 2 s and only the encrypted blob remains |
| T-LEAK-1 | FLAG_SECURE | `adb shell screencap` returns a black frame. The recents thumbnail is blank. iOS: a privacy overlay is shown in the app switcher. |
| T-LEAK-2 | Backup exclusion | `adb backup` / `bmgr backupnow` / D2D transfer contains no vault files. iOS: every vault URL has `isExcludedFromBackup == true`. |
| T-LEAK-3 | No disk image cache | After browsing 200 thumbnails, `cacheDir` and `code_cache` contain no decodable images |
| T-LEAK-4 | Logs | `logcat` / `os_log` during a full session contains no PIN, key material, filenames, or paths |
| T-SHARE-1 | Share via ContentProvider | The URI grant is revoked after the share finishes. A second `openFile` throws `SecurityException`. |
| T-PANIC-1 | Shake → lock | Injected accelerometer events lock the vault and wipe the key within 500 ms |

## 4. Zero-visibility E2E (release gate, PRD Step 24)

Run on the **OEM matrix**: Pixel (stock), Samsung One UI, Realme/ColorOS, Xiaomi HyperOS, OnePlus, plus one Android 10 and the latest Android. Add the latest iPhone and the oldest supported iOS.

For each device, capture 5 photos and 1 video, and import 3 gallery images (the originals are deleted). Then check:

1. System Gallery / Photos app: **0 new items**.
2. Google Photos (including the "On this device" tab): 0.
3. Instagram, WhatsApp, and Gmail attachment pickers: 0.
4. The OEM file manager and "Recent files": 0.
5. USB/MTP browse from a PC: nothing under `Android/data` or DCIM.
6. `adb shell content query --uri content://media/external/images/media`: no rows that point to the app.
7. Launcher search and Settings → Apps: shows only "Calculator+". The calculator works fully.
8. Settings → Storage → Images: the size has not changed.
9. Reboot, then repeat 1–4. Still 0.

**Pass = every cell is 0 on every device.** OEM galleries (for example ColorOS "Recently deleted" and Samsung "Trash") are the most likely to fail, because the *import* path deletes originals through MediaStore. Add a check that the import flow calls `MediaStore.createDeleteRequest` / `PHAssetChangeRequest.deleteAssets` and that the user has confirmed.

## 5. Static and build checks (CI, every PR)

- **T-NET-1:** run `aapt2 dump permissions app-release.apk` and fail if it contains `INTERNET`, `READ_MEDIA_*`, `MANAGE_EXTERNAL_STORAGE`, or `ACCESS_NETWORK_STATE`.
- **T-NET-2:** a dependency scan fails on OkHttp, Firebase, Crashlytics, or analytics SDKs. On iOS, fail on any `NSAppTransportSecurity` exception and on links to analytics frameworks. At runtime, run the full suite under a device-wide firewall or proxy and expect 0 outbound connections from the app UID.
- **T-BUILD-1:** grep the APK/IPA strings for `vault|secret|hide|private` (PRD Step 2) and expect zero hits.
- **T-BUILD-2:** the release build has R8 enabled and no `Log.d`/`print`. The manifest has `allowBackup=false`, `dataExtractionRules` set, and `debuggable=false`.
- **T-DEP:** `security-crypto` is **not** on the classpath (it is deprecated). SQLCipher and Tink are at pinned versions.

## 6. Gaps the PRD does not cover (add tests when they are designed)
- Upgrading from one format version to the next, including migration if the app is killed partway through.
- Running out of disk space during an encrypted write. The vault must never be left with a half-written blob that counts as valid (write to a temp file, then rename atomically).
- Restoring an exported `.svault` onto a new device and onto the other platform.
- Accessibility: the PIN pad works with TalkBack and VoiceOver without speaking the digits aloud.
