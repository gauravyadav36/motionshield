# MotionShield for Android

Native Android shell around the MotionShield web app, adding platform
defenses a browser cannot provide:

- **FLAG_SECURE** — screenshots and screen recording are blocked by the
  OS, and the Recents preview is blanked. This defeats the
  "screen + touch recording" attacker at the platform level.
- **No INTERNET permission** — the app physically cannot send your PIN,
  taps or coordinates anywhere. Only `VIBRATE` is requested.
- **Secure local origin** — assets are served via `WebViewAssetLoader`
  (`https://appassets.androidplatform.net`), so WebCrypto PBKDF2 and
  localStorage work with nothing leaving the device.
- **Navigation locked** to the bundled pages; file/content access and
  WebView debugging are disabled; backups are off (`allowBackup=false`).

The entry protocol itself (shuffled pad, Shield+ offset + decoys,
leakage meter, simulator) is the shared web code in
`app/src/main/assets/www/`, synced from the repo root.

## Build

Option A — GitHub Actions (no local setup): every push touching the
Android or web files runs `.github/workflows/android.yml` and uploads
`motionshield-debug-apk` as a build artifact. Download it from the
Actions tab and install on your phone (allow "install unknown apps"
for your browser/files app).

Option B — Android Studio: open this `android/` folder, let it sync,
then Run ▶ on a device/emulator. To refresh the bundled web code after
editing the root web files:

```bash
bash scripts/sync-android-assets.sh   # from repo root
```

Option C — command line (JDK 17 + Android SDK + Gradle 8.7):

```bash
bash scripts/sync-android-assets.sh
gradle -p android assembleDebug
# APK: android/app/build/outputs/apk/debug/app-debug.apk
```

## Notes

- Debug APKs are for testing. A Play Store release needs a signed
  release build (`assembleRelease` with your keystore) — never commit
  keystores or passwords to the repo.
- Passkeys inside WebView are limited; the native Credential Manager
  API is the production path (roadmap).
- Demo only: use a throwaway PIN, never a real banking/phone PIN.
