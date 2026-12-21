#!/usr/bin/env bash
# Run each installer with its native package manager in a disposable container.
set -euo pipefail
cd "$(dirname "$0")/.."
arch=${1:?architecture required}
version=${2:?version required}
app_version=${3:-$version}
case "$arch" in
  amd64) machine=x86_64; arch_image=archlinux:base ;;
  arm64) machine=aarch64; arch_image=ghcr.io/menci/archlinuxarm:base ;;
  *) exit 2 ;;
esac
test "$(uname -m)" = "$machine"

failed=()
for target in ubuntu fedora opensuse arch; do
  case "$target" in
    ubuntu) image=ubuntu:24.04 ;;
    fedora) image=fedora:44 ;;
    opensuse) image=opensuse/tumbleweed:latest ;;
    arch) image=$arch_image ;;
  esac
  echo "Testing $target/$arch installers"
  if docker run --rm -i --platform "linux/$arch" --mount "type=bind,source=$PWD/dist,target=/dist,readonly" \
    "$image" bash -euo pipefail -s -- "$target" "$arch" "$machine" "$version" "$app_version" <<'CONTAINER'
target=$1 arch=$2 machine=$3 version=$4 app_version=$5
test "$(uname -m)" = "$machine"
case "$target" in
  ubuntu)
    useradd -m proxysail
    export DEBIAN_FRONTEND=noninteractive SUDO_USER=proxysail
    apt-get update -qq
    apt-get install -y --no-install-recommends "/dist/proxysail_${version}_$arch.deb" xvfb xauth x11-utils
    test -x /usr/libexec/proxysail-tun-worker
    user_home=/home/proxysail
    app="$user_home/.local/bin/proxysail"
    test -x "$user_home/.local/opt/proxysail/proxysail-core"
    test "$(runuser -u proxysail -- "$app" --version)" = "$app_version"
    grep -Fxq "Exec=\"$user_home/.local/opt/proxysail/proxysail\"" "$user_home/.local/share/applications/proxysail.desktop"
    runuser -u proxysail -- xvfb-run -a bash -euc '
      export PROXYSAIL_HOME="$HOME/.proxysail"
      "$1" >"$HOME/launch.log" 2>&1 &
      pid=$!
      trap "kill $pid 2>/dev/null || true; wait $pid || true" EXIT
      for attempt in {1..100}; do
        if xwininfo -root -tree | grep -F "(\"proxysail\" \"proxysail\")" >/dev/null; then exit 0; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.2
      done
      cat "$HOME/launch.log" >&2
      exit 1
    ' _ "$app"
    touch "$user_home/.proxysail/release-test"
    apt-get purge -y proxysail
    test ! -e "$app"
    test -f "$user_home/.proxysail/release-test"

    work=$(mktemp -d)
    chmod 755 "$work"
    name="proxysail-$version-linux-$arch"
    tar -xzf "/dist/$name.tar.gz" -C "$work"
    prefix="$user_home/portable"
    for attempt in 1 2; do
      runuser -u proxysail -- env PROXYSAIL_INSTALL_PREFIX="$prefix" "$work/$name/install.sh"
    done
    test "$(runuser -u proxysail -- "$prefix/bin/proxysail" --version)" = "$app_version"
    runuser -u proxysail -- env PROXYSAIL_INSTALL_PREFIX="$prefix" "$work/$name/uninstall.sh"
    test ! -e "$prefix/bin/proxysail"
    test -f "$user_home/.proxysail/release-test"
    exit 0
    ;;
  fedora)
    dnf -y --setopt=install_weak_deps=False install "/dist/proxysail-$version-1.$machine.rpm"
    ;;
  opensuse)
    zypper --non-interactive --gpg-auto-import-keys refresh
    zypper --non-interactive install --allow-unsigned-rpm --no-recommends "/dist/proxysail-$version-1.$machine.rpm"
    ;;
  arch)
    pacman_options=(--noconfirm)
    # The ARM runner's Docker sandbox rejects the nested Landlock filesystem sandbox.
    if [[ $arch == arm64 ]]; then
      pacman_options+=(--disable-sandbox-filesystem)
    fi
    pacman -Syu "${pacman_options[@]}"
    pacman -U "${pacman_options[@]}" "/dist/proxysail-$version-1-$machine.pkg.tar.zst"
    ;;
esac
test "$(proxysail --version)" = "$app_version"
test -x /usr/libexec/proxysail-tun-worker
test -x /usr/libexec/proxysail-core
grep -Fxq 'Exec=/usr/bin/proxysail' /usr/share/applications/proxysail.desktop
for dependency in ip pkexec zenity xdg-open; do
  command -v "$dependency" || { echo "$target/$arch: missing installed command $dependency" >&2; exit 1; }
done
case "$target" in
  arch) pacman -R --noconfirm proxysail ;;
  *) rpm -e proxysail ;;
esac
test ! -e /usr/bin/proxysail
CONTAINER
  then
    echo "$target/$arch installer tests passed"
  else
    failed+=("$target/$arch")
  fi
done
if (( ${#failed[@]} > 0 )); then
  printf 'Installer tests failed: %s\n' "${failed[*]}" >&2
  exit 1
fi
