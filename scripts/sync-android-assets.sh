#!/usr/bin/env bash
# Copy the web app into the Android assets folder.
# Run after changing any web file, before building the APK.
set -euo pipefail
cd "$(dirname "$0")/.."
dest="android/app/src/main/assets/www"
mkdir -p "$dest"
cp index.html styles.css app.js motionshield-core.js manifest.webmanifest icon.svg icon-192.png icon-512.png "$dest/"
echo "Synced web assets -> $dest"
ls -1 "$dest"
