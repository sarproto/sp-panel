#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
output=${1:-dist}
version=${2:-${ST_VERSION:-}}
if [[ -z $version && -f ../VERSION ]]; then
  version=$(tr -d '[:space:]' < ../VERSION)
fi
version=${version:-0.1.0-dev}
mkdir -p "$output"
output=$(cd "$output" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp LICENSE "$work/LICENSE"
for arch in amd64 arm64; do
  name="st-linux-$arch.tar.xz"
  GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build \
    -trimpath -buildvcs=false -ldflags="-s -w -X main.version=$version" -o "$work/st" .
  chmod 0755 "$work/st"
  tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    -cJf "$output/$name" -C "$work" LICENSE st
  (cd "$output" && sha256sum "$name" > "$name.sha256" && sha256sum -c "$name.sha256")
done
