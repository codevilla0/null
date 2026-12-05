# Vault — private, offline, encrypted photo vault

An openly-named private gallery for Android and iOS. Photos you take or import live **only**
inside this app, encrypted, in storage no other app or person can read. No account, no cloud,
no internet. If you forget your PIN, the data is gone — there is no reset, because there is no
server that could reset it.

> Status: the **security core is complete and tested on both platforms**. A signed Android
> release APK is in `release/` (`cd android && ./gradlew :app:assembleRelease` rebuilds it).
> It has been built and checked (permissions: camera only; not debuggable; backup off) but
> **not yet run on a phone**. The iOS app UI is not built yet. See [docs/BUILD.md](docs/BUILD.md).

## What's here

| Path | What it is | Verified |
|---|---|---|
| [spec/CONTAINER_FORMAT.md](spec/CONTAINER_FORMAT.md) | The encryption + file-format spec both platforms follow | — |
| `android/core` | Pure-Kotlin crypto + on-disk vault store (no Android, no network) | ✅ 42 unit tests |
| `ios/CalcCore` | The same format in Swift + CryptoKit | ✅ 2265 checks |
| [spec/vectors/v1.json](spec/vectors/v1.json) | Shared test vectors — proves Android & iOS are byte-identical | ✅ both suites |
| `android/app` | Android app: hardened manifest, in-app camera, encrypted gallery | ✅ builds; signed APK in `release/` |
| [docs/](docs/) | Features, security model, how it compares, build steps | — |

## Run the tested core

```bash
cd android && ./gradlew :core:test        # 42 Kotlin tests
cd ios/CalcCore && swift run CalcCoreChecks # 2265 Swift checks, incl. shared vectors
```

## Read next

- [docs/FEATURES.md](docs/FEATURES.md) — every feature, why it's in, and how it compares to other vault apps.
- [docs/SECURITY.md](docs/SECURITY.md) — exactly how safe your photos are from other apps, the OS, cloud, and forensics, and how the in-app camera works.
- [docs/ADR-001-architecture-and-test-strategy.md](docs/ADR-001-architecture-and-test-strategy.md) — the design decision and full test plan.
