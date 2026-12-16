#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
arch=${1:?architecture}
version=${2:?version}
out=$(realpath "${3:-build}")
[[ $arch == amd64 || $arch == arm64 ]]
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
# Use the same verified Wintun files for setup and portable downloads.
curl -fsSL --retry 3 https://www.wintun.net/builds/wintun-0.14.1.zip -o "$stage/wintun.zip"
echo "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51  $stage/wintun.zip" | sha256sum -c -
unzip -p "$stage/wintun.zip" "wintun/bin/$arch/wintun.dll" > "$out/bin/wintun.dll"
unzip -p "$stage/wintun.zip" wintun/LICENSE.txt > "$out/bin/wintun-LICENSE.txt"

mkdir -p "$stage/portable/user-data"
bash scripts/build-release.sh windows "$arch" "$stage/portable/ProxySail.exe" portable
cp "$out/bin/wintun.dll" "$out/bin/wintun-LICENSE.txt" "$stage/portable/"
(cd "$out/notices" && zip -q -9 -r "$stage/portable/ProxySail-notices.zip" .)
name="ProxySail-$version-windows-$arch-portable.zip"
(cd "$stage/portable" && zip -q -9 "$stage/$name" ProxySail.exe proxysail-core.exe \
  proxysail-tun-worker.exe wintun.dll wintun-LICENSE.txt ProxySail-notices.zip user-data/)
mv "$stage/$name" "$out/$name"
