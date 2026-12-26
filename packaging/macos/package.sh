#!/usr/bin/env bash
set -euo pipefail
payload=build/macos/payload
app="$payload/Applications/ProxySail.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" dist
install -m755 build/bin/ProxySail "$app/Contents/MacOS/ProxySail"
install -m755 build/bin/proxysail-core "$app/Contents/MacOS/proxysail-core"
mkdir -p "$payload/Library/PrivilegedHelperTools"
install -m755 build/bin/proxysail-tun-worker "$payload/Library/PrivilegedHelperTools/org.proxysail.tun"
install -m644 packaging/macos/ProxySail.icns "$app/Contents/Resources/"
rm -f "$app/Contents/Resources/notices/THIRD_PARTY.md"
cp -R build/notices "$app/Contents/Resources/"
cat >"$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.proxysail.desktop</string>
<key>CFBundleName</key><string>ProxySail</string>
<key>CFBundleIconFile</key><string>ProxySail.icns</string>
<key>CFBundleExecutable</key><string>ProxySail</string>
<key>NSCameraUsageDescription</key><string>Scan a QR code to import a proxy node or subscription.</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>$PROXYSAIL_VERSION</string>
<key>CFBundleShortVersionString</key><string>$PROXYSAIL_VERSION</string>
</dict></plist>
PLIST
codesign --force --sign - "$app/Contents/MacOS/proxysail-core"
codesign --force --sign - "$payload/Library/PrivilegedHelperTools/org.proxysail.tun"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
# Keep Installer from updating a copy of the app outside /Applications.
components=build/macos/components.plist
pkgbuild --analyze --root "$payload" "$components"
/usr/libexec/PlistBuddy -c 'Set :0:BundleIsRelocatable false' "$components"
pkgbuild --root "$payload" --component-plist "$components" \
  --install-location / --identifier org.proxysail.desktop \
  --version "$PROXYSAIL_VERSION" "dist/ProxySail-$PROXYSAIL_VERSION-macos-$1.pkg"
