#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
os=${1:?OS} arch=${2:?architecture} output=${3:?output}
flags="-s -w -buildid="
suffix=
if [[ $os == windows ]]; then
  # The bundled backend uses inherited IPC pipes and needs no console.
  suffix=.exe
  flags+=" -H=windowsgui"
fi
export GOOS="$os" GOARCH="$arch" CGO_ENABLED=0
directory=$(dirname "$output")
mkdir -p "$directory"
go build -mod=readonly -trimpath -buildvcs=true -ldflags "$flags" -o "$directory/proxysail-tun-worker$suffix" ./cmd/proxysail-tun-worker
app_flags=$flags
core_flags=$flags
if [[ ${4:-} == portable ]]; then
  [[ $os == windows ]]
  digest=$(sha256sum "$directory/proxysail-tun-worker.exe" | cut -d' ' -f1)
  app_flags+=" -X github.com/zatxm/proxysail-app/internal/appmeta.portableBuild=1"
  core_flags+=" -X github.com/zatxm/proxysail-app/internal/tunbridge.portableWorkerSHA256=$digest"
fi
go build -mod=readonly -trimpath -buildvcs=true -ldflags "$app_flags" -o "$output" .
go build -mod=readonly -trimpath -buildvcs=true -ldflags "$core_flags" -o "$directory/proxysail-core$suffix" ./cmd/proxysail-core

# Keep test-only overrides and probes out of all desktop builds.
for binary in "$output" "$directory/proxysail-core$suffix" "$directory/proxysail-tun-worker$suffix"; do
  if LC_ALL=C grep -aEq 'PROXYSAIL_(CORE_TEST|CONSOLE_PROBE|TEST_)' "$binary"; then
    echo "Unexpected test code in $binary" >&2
    exit 1
  fi
done
