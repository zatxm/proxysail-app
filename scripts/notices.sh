#!/usr/bin/env bash
set -euo pipefail
dir=build/notices
mkdir -p "$dir/modules"
rm -f "$dir/THIRD_PARTY.md"
cp README.md README.en.md LICENSE packaging/COPYING.* "$dir/"
tar -xOzf internal/ruledata/assets/proxysail-core-rules.tar.gz ./sources.json > "$dir/routing-data-sources.json"
modules=$(GOWORK=off go list -deps -f '{{with .Module}}{{.Path}} {{.Dir}}{{end}}' . | sort -u)
while read -r name path; do
  [[ -n "$path" ]] || continue
  for file in LICENSE LICENSE.txt LICENSE.md COPYING; do
    if [[ -f "$path/$file" ]]; then install -m 644 "$path/$file" "$dir/modules/${name//\//_}.txt"; break; fi
  done
done <<< "$modules"
