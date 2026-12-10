#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) != 0 ]] || { echo 'Run as your desktop user, without sudo.' >&2; exit 1; }
prefix=${PROXYSAIL_INSTALL_PREFIX:-"$HOME/.local"}
target=$(realpath -m -- "$prefix/opt/proxysail")
for pid in $(pgrep -u "$(id -u)" -x proxysail || true); do
  executable=$(readlink "/proc/$pid/exe" 2>/dev/null || true)
  case "$executable" in
    "$target/proxysail"|"$target/proxysail (deleted)")
      echo 'Close ProxySail first so it can restore your proxy settings.' >&2; exit 1 ;;
  esac
done
if [[ -L "$prefix/bin/proxysail" && $(readlink "$prefix/bin/proxysail") == "$target/proxysail" ]]; then rm "$prefix/bin/proxysail"; fi
rm -f "$prefix/share/applications/proxysail.desktop" "$prefix/share/icons/hicolor/scalable/apps/proxysail.svg"
for size in 16 32 48 64 128 256; do rm -f "$prefix/share/icons/hicolor/${size}x${size}/apps/proxysail.png"; done
rm -rf -- "$target"
echo 'Uninstalled. Your profiles and logs in ~/.proxysail were preserved.'
