#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
output=${1:-dist}
mkdir -p "$output"
output=$(cd "$output" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp LICENSE "$work/LICENSE"
for arch in amd64 arm64; do
  name="spui-linux-$arch.tar.xz"
  GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build \
    -trimpath -buildvcs=false -ldflags="-s -w" -o "$work/spui" .
  chmod 0755 "$work/spui"
  tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    -cJf "$output/$name" -C "$work" LICENSE spui
  (cd "$output" && sha256sum "$name" > "$name.sha256" && sha256sum -c "$name.sha256")
done
