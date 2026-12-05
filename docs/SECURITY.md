# How safe are your photos — the security model

This answers one question in plain terms: **once a photo is in the vault, who can see it?**
Short answer: only someone who both has your device *and* knows your PIN. Not other apps, not
the phone maker, not us (there is no "us" — nothing leaves the phone), not someone who pulls the
chip off the board.

Everything below is enforced by the code in `android/core` (tested) and the Android app layer,
and mirrored on iOS.

## 1. Safe from other apps on the same phone

When you take or import a photo, it is encrypted and written to the app's **private sandbox**
(`/data/data/plus.calc.vault/files` on Android, the app container on iOS). On Android this
directory is created by the OS with Unix permission `0700`, owned by this app's own Linux user id.

- **Instagram, WhatsApp, Google Photos, file managers** — every other app runs as a *different*
  Linux user id. The OS kernel refuses them read access to our folder. This is not a setting we
  turned on; it is how Android isolates apps, and it cannot be bypassed without root.
- **The system gallery / MediaStore** — our files are never registered with `MediaStore`, and the
  app does not hold `READ_MEDIA_IMAGES` or any storage permission (verify:
  `aapt2 dump permissions app-release.apk` shows **only `CAMERA`**). A photo picker in any app
  queries MediaStore, finds nothing of ours, and shows an empty result.
- **They aren't JPEGs anyway** — on disk each file is a `.bin` blob of AES-256-GCM ciphertext with a
  random name. Even an app with root that read the bytes would see noise, not an image.

The on-device test `app/src/androidTest/.../ZeroVisibilityTest.kt` asserts exactly this: after an
import, the MediaStore image count is unchanged and no plaintext JPEG header exists anywhere in
the app's storage or cache.

## 2. Safe from someone looking over your shoulder or grabbing the phone

- **Screenshots & screen recording are blocked** (`FLAG_SECURE`). The app-switcher preview is blank,
  and screen-capture apps get a black frame.
- **Auto-lock:** the instant the app goes to the background, the key is wiped from memory. Coming
  back requires the PIN again.
- **Optional duress PIN:** you can set a second PIN that opens a separate vault. If someone
  forces you to "open it", you can give that PIN; the real photos stay encrypted under a key that
  PIN can't reach. **Limit:** this hides *what* the real photos are, not *that* there is more
  data. The app's storage size (visible in Settings → Apps) counts both vaults, so a duress vault
  showing 0 photos next to 2 GB of app data gives the game away. Put some ordinary photos in the
  duress vault so it looks lived-in, and don't rely on it against someone who checks storage.
- **Lockout:** wrong PINs trigger growing delays (30s, 1m, 5m, 15m, 1h). Every PIN check goes
  through the lockout gate; the count survives app restarts, a restart begins the current wait
  again in full, and a damaged counter file falls back to the longest wait rather than zero.
  A "wipe after N wrong tries" option exists in the core but is **off** and can never be set
  below 10, so a child or a fumble can't destroy your photos.

## 3. Safe from the phone maker, backups, and the cloud

- **No internet.** The app requests no network permission at all. It cannot phone home, sync, or
  leak, because the OS would deny any network call.
- **Nothing in Google/Apple backup.** `allowBackup=false` plus `dataExtractionRules` exclude the
  vault from Google One backup, `adb backup`, and phone-to-phone transfer (Smart Switch, Clone
  Phone). On iOS every vault file is marked `isExcludedFromBackup`, so it's not in iCloud or
  iTunes/Finder backups.
- **No analytics, no crash reporting.** There is no third-party SDK that could ship a file off the
  device.

## 4. Safe from technical attack on the encryption

- **Your PIN never unlocks a file directly.** It runs through PBKDF2 (≥250,000 iterations) to make
  guessing slow, producing a key that only unwraps the vault's master key (the "DEK").
- **Your PIN is bound to this phone's hardware.** On Android, before PBKDF2 the PIN is run through
  HMAC with a key generated inside the Keystore (StrongBox when the phone has one) that can never
  be exported. Someone who copies the vault files off the phone can't test PINs on their own
  computer; every guess has to run on this phone, behind the lockout. The key needs no
  fingerprint and isn't reset by lock-screen changes, so it can't lock you out; it is erased only
  with the app's data. (Vaults created by builds before 1.0.5 don't have this; make a new vault
  to get it. iOS: not built yet.)
- **Every file has its own key**, wrapped by the master key and listed in the vault's index.
  Deleting a photo removes its key from the index.
- **Old copies of the index and PIN file are dead too.** Phone storage doesn't overwrite in place,
  so earlier versions of the index (still holding deleted photos' keys) and of the PIN file (still
  opening with a PIN you changed) can linger in free flash blocks. On Android each write of these
  files is sealed under a brand-new Keystore key and the previous key is deleted, so those
  leftovers no longer decrypt, and an attacker can't roll the index back to an older version
  either. (This is why we *don't* rely on "overwrite 3×", which doesn't work on phone storage.)
  Limit: a forensic image taken *before* the delete, replayed into the same phone's secure
  hardware, could still use the old key.
- **Tamper-evident.** Every byte is authenticated (AES-GCM). Flip one bit of a file, cut it short,
  or reorder its chunks and decryption refuses rather than returning corrupted or partial data.
  The test suite flips every single byte of every structure and confirms each is rejected.
- **Keys live in RAM only while unlocked**, in byte arrays that are zeroed on lock. Decrypted
  photo bytes are wiped as soon as they're turned into an on-screen image. The PIN you type is
  held by the text field as a normal string, which can't be wiped; it is gone once the screen
  closes and memory is reused.

## 5. The honest limits

- If you **forget your PIN**, there is no recovery. That's the price of no server.
- A photo in the vault is safe; but a copy you took with the *normal* camera app before importing,
  or shared out to another app, is outside the vault and outside this protection.
- **Video** must pass briefly through a temporary file before it's encrypted (there's no
  memory-only video path on the camera APIs). That temp file is written to no-backup storage and
  crypto-deleted immediately; it's a small, documented window, unlike photos which never hit disk.
- "Secure against someone with your unlocked phone in hand" is only as strong as your PIN and your
  auto-lock habit.

---

## How the in-app camera keeps the first photo inside the app

This is the core of the design, so here is the exact path a photo takes:

```
 You tap the shutter
        │
        ▼
 CameraX takePicture(OnImageCapturedCallback)   ← the in-MEMORY overload, on purpose
        │   (we never call the takePicture(OutputFileOptions) overload that writes to disk)
        ▼
 ImageProxy  →  JPEG bytes in RAM
        │
        ▼
 rotate upright, make a small thumbnail  (all in RAM)
        │
        ▼
 encrypt with a fresh per-file key  →  write .bin blob to the private sandbox
        │
        ▼
 zero the plaintext byte arrays
```

The photo is **born inside the app**. It is never handed to the OS camera app, never written to
DCIM, never announced to MediaStore. That's why, right after you shoot, opening the normal Gallery
shows nothing — there is nothing there to show.

Because it's our own camera (CameraX / AVFoundation), the app controls quality directly:
full-resolution capture at JPEG quality 95, max-quality capture mode, front/back lens switch, and
room to add flash, grid, timer, and HDR without ever changing the "stays in the app" guarantee.
