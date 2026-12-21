#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $(id -u) != 0 ]] || { echo 'Run as your desktop user, without sudo.' >&2; exit 1; }
for lib in libX11.so.6; do
  ldconfig -p 2>/dev/null | grep -F "$lib" >/dev/null || { echo "Missing $lib; install the runtime dependencies in README.md." >&2; exit 1; }
done
prefix=$(realpath -m -- "${PROXYSAIL_INSTALL_PREFIX:-$HOME/.local}")
target="$prefix/opt/proxysail"
mkdir -p "$target" "$prefix/bin" "$prefix/share/applications" "$prefix/share/icons/hicolor/scalable/apps"
install -m 755 proxysail proxysail-core uninstall.sh "$target/"
install -m 644 README.md README.en.md LICENSE "$target/"
cp -R --remove-destination licenses "$target/"
rm -f "$target/THIRD_PARTY.md"
ln -sfn "$target/proxysail" "$prefix/bin/proxysail"
install -m 644 proxysail.svg "$prefix/share/icons/hicolor/scalable/apps/proxysail.svg"
cat > "$prefix/share/applications/proxysail.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=ProxySail
Name[zh_CN]=ProxySail
Name[zh_HK]=ProxySail
Name[zh_TW]=ProxySail
Comment=Lightweight multiprotocol proxy client
Comment[zh_CN]=轻量多协议代理客户端
Comment[zh_HK]=轻量多协议代理客户端
Comment[zh_TW]=轻量多协议代理客户端
Exec="$target/proxysail"
Icon=proxysail
Terminal=false
Categories=Network;
StartupWMClass=proxysail
EOF
for size in 16 32 48 64 128 256; do
 install -D -m 644 "icons/${size}x${size}/proxysail.png" "$prefix/share/icons/hicolor/${size}x${size}/apps/proxysail.png"
done
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -f -t "$prefix/share/icons/hicolor" >/dev/null 2>&1 || true
command -v update-desktop-database >/dev/null && update-desktop-database "$prefix/share/applications" || true
echo "Installed. Open ProxySail from the application menu, or run: $target/proxysail"
