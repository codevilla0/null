# Build & run

## The security core (works anywhere, offline)

```bash
# Android/Kotlin core — 42 unit tests
cd android && ./gradlew :core:test

# iOS/Swift core — 2265 checks incl. the shared cross-platform vectors
cd ios/CalcCore && swift run CalcCoreChecks
```

> Note on this workspace: it has no internet and only the Xcode **Command Line Tools**, so the iOS
> tests run as an executable (`swift run CalcCoreChecks`) instead of `swift test`, and the Android
> **app** module can't fetch CameraX/Compose. The cores above are fully exercised regardless.

## The Android app (needs Android Studio + internet + a device)

1. `cd android && ./gradlew :app:assembleRelease` → `app/build/outputs/apk/release/app-release.apk`.
   Signing uses `android/keystore/vault-release.jks` (gitignored). **Back that folder up** —
   without it you can never publish an update that installs over this app.
2. Install and run on a **real device** (the camera and Keystore/StrongBox behave fully only on
   hardware). Grant the camera permission when asked.
5. Create a PIN, tap **+**, take a photo. Then open the system Gallery — it will be empty.

Verify the guarantees:

```bash
# Only CAMERA should appear — no INTERNET, no media/storage permissions.
aapt2 dump permissions app/build/outputs/apk/release/app-release.apk

# On-device acceptance (MediaStore stays empty, no plaintext on disk):
./gradlew :app:connectedAndroidTest
```

## iOS app

The Swift crypto core (`ios/CalcCore`) is complete and tested. The SwiftUI screens (camera,
gallery, unlock) are the remaining work; mirror the Android app's flow and the camera path in
[SECURITY.md](SECURITY.md), using `AVCapturePhotoOutput` delivered to memory (no `PHPhotoLibrary`
write) and `CalcCore` for storage.
