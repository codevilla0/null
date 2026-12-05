# Features — what's in, why, and how it compares

## The features, and why each one is here

| Feature | What it does | Why it's in |
|---|---|---|
| **Built-in camera** | Take photos inside the app; they're encrypted the instant they're captured | So a private photo never exists as a plain file the gallery or other apps can see — not even for a moment |
| **Own camera quality controls** | Full-resolution, JPEG quality 95, max-quality mode, front/back lens | A private camera shouldn't mean a worse photo; we drive the real camera hardware directly |
| **Import existing photos** | Move photos already on the phone into the vault | The caller deletes the original after import, so there's one copy and it's encrypted |
| **Encrypted gallery** | Browse thumbnails and full images | Thumbnails and images are decrypted only in memory, only while on screen — never cached to disk |
| **PIN lock** | 6+ digit PIN, slow-hashed | The one thing between an attacker and your photos; made deliberately slow to guess |
| **Biometric unlock (planned, not built)** | Fingerprint/Face unlock as a shortcut | Convenience, backed by the secure chip — but the PIN always still works, so biometrics can't lock you out |
| **Duress PIN (optional)** | A second PIN opens a separate vault (the app's total storage size still counts both) | If you're forced to open the app, you can — without revealing the real photos |
| **Auto-lock** | Wipes the key from memory when the app backgrounds | A grabbed, still-warm phone is still locked |
| **Screenshot block** | `FLAG_SECURE` | Stops screenshots, screen recorders, and the app-switcher thumbnail from leaking a view |
| **Crypto-erase delete** | Deleting a photo destroys its key | Instantly unrecoverable, unlike a normal delete that leaves data on the flash |
| **Fully offline** | No internet permission at all | Nothing can be synced, tracked, or leaked off the device |
| **No account** | Nothing to sign up for | No server means no database to breach and no one (including us) who can see your photos |

## How it's different from what's already on the market

Most "photo vault / photo locker" apps in the stores share a few weaknesses. Here's where this
design deliberately differs:

| Common vault apps | This vault |
|---|---|
| Import from the gallery, so the photo **already existed** as a normal file (often still in a `.thumbnails` cache or cloud backup) | **Camera is built in** — a photo can be born encrypted and never exist as a plain file |
| Often ask for **storage/"all files"** permission | Asks for **camera only**; no storage or media permission at all |
| Many are **ad-supported and online**, sending analytics; some upload "for backup" | **Zero network permission** — it physically can't send anything |
| Frequently store a recoverable password or offer "email reset" — meaning the data is recoverable by *someone* | **No reset, no server** — only your PIN can derive the key |
| Some only *hide* files (rename, move) without real encryption | **AES-256-GCM** on every file, with per-file keys and authentication |
| "Delete" just unlinks the file, leaving it carvable | **Crypto-erase** makes deleted photos undecryptable |
| Backups/phone-transfer often carry the hidden folder along | **Excluded from cloud backup and phone-to-phone transfer** |
| Weak or no protection against a forced unlock | **Duress PIN** opens a decoy vault |

The honest trade-off we accept in exchange: **no cloud and no password recovery.** That's the
same trade-off that makes the privacy real — there's no copy of your photos or your key anywhere
but on your device.

## Not yet built (clear next steps)

- Video capture (photos are done; video needs the documented temp-file-then-encrypt path).
- Albums/folders, search, and sharing-out with a self-revoking link.
- A "move into vault then delete original" picker flow with the system delete confirmation.
- iOS app UI (the iOS crypto core is done and tested; the SwiftUI screens are the remaining work).
