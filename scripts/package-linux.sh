#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
version=${PROXYSAIL_VERSION:-1.0.0}
if [[ ${PROXYSAIL_PACKAGE_PREBUILT:-0} == 1 ]]; then
  arch=${ARCH:?missing target architecture}
else
  arch=$(go env GOARCH)
  bash scripts/build-release.sh linux "$arch" build/bin/proxysail
  bash scripts/notices.sh
fi
[[ -x build/bin/proxysail ]] || { echo 'Missing build/bin/proxysail' >&2; exit 1; }
mkdir -p dist
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
name="proxysail-$version-linux-$arch"
mkdir -p "$tmp/$name"
install -m 755 build/bin/proxysail build/bin/proxysail-core packaging/install.sh packaging/uninstall.sh "$tmp/$name/"
install -m 644 packaging/proxysail.svg README.md README.en.md THIRD_PARTY.md LICENSE "$tmp/$name/"
cp -R packaging/icons "$tmp/$name/icons"
mkdir -p "$tmp/$name/licenses"
install -m 644 packaging/COPYING.* "$tmp/$name/licenses/"
install -m 644 build/notices/routing-data-sources.json "$tmp/$name/licenses/"
cp -R build/notices/modules "$tmp/$name/licenses/"
if [[ ${1:-} != --deb-only ]]; then tar -czf "dist/$name.tar.gz" -C "$tmp" "$name"; fi
if [[ ${1:-} == --deb-only ]]; then command -v dpkg-deb >/dev/null; fi
if command -v dpkg-deb >/dev/null; then
  root="$tmp/deb"
  mkdir -p "$root/DEBIAN" "$root/usr/share/proxysail"
  cp -R "$tmp/$name/." "$root/usr/share/proxysail/"
  install -Dm755 build/bin/proxysail-tun-worker "$root/usr/libexec/proxysail-tun-worker"
  install -m 755 packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm "$root/DEBIAN/"
  cat > "$root/DEBIAN/control" <<EOF
Package: proxysail
Version: $version
Architecture: $arch
Maintainer: zatxm
Section: net
Priority: optional
Depends: libx11-6, zenity, iproute2, pkexec, polkitd, util-linux
Recommends: fonts-noto-cjk
Description: ProxySail lightweight multiprotocol desktop client
 Native Fego desktop client installed in the invoking desktop user's .local.
EOF
  dpkg-deb --root-owner-group -Zxz -z9 --build "$root" "dist/proxysail_${version}_${arch}.deb"
fi
if [[ ${1:-} == --deb-only ]]; then
  deb="proxysail_${version}_${arch}.deb"
  digest=$(sha256sum "dist/$deb")
  for manifest in "dist/$name.sha256" dist/SHA256SUMS; do
    entry=$deb
    [[ $manifest != dist/SHA256SUMS ]] || entry="dist/$deb"
    touch "$manifest"
    awk -v entry="$entry" '$2 != entry' "$manifest" > "$tmp/manifest"
    printf '%s  %s\n' "${digest%% *}" "$entry" >> "$tmp/manifest"
    mv "$tmp/manifest" "$manifest"
  done
  exit 0
fi
(cd dist; sha256sum "$name.tar.gz" > "$name.sha256"; if [[ -f "proxysail_${version}_${arch}.deb" ]]; then sha256sum "proxysail_${version}_${arch}.deb" >> "$name.sha256"; fi)
(sed "s#  #  dist/#" "dist/$name.sha256" > dist/SHA256SUMS)
echo "Packages are in dist/ ($arch)."
