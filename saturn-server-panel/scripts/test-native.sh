#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

fetch() {
  local repo=$1 version=$2 asset=$3 digest=$4 dest=$5
  curl --fail --silent --show-error --location --retry 2 --max-time 120 \
    "https://github.com/TrustTunnel/$repo/releases/download/$version/$asset" -o "$work/$asset"
  printf '%s  %s\n' "$digest" "$work/$asset" | sha256sum --check
  mkdir "$work/$dest"
  tar -xzf "$work/$asset" -C "$work/$dest" --strip-components=1
}

fetch TrustTunnel v1.3.1 trusttunnel-v1.3.1-linux-x86_64.tar.gz \
  29fd330eafab37eb8ab668dcbd57aa8f99b46e26b268e5dc9b416a483fadca97 endpoint
fetch TrustTunnelClient v1.3.0 trusttunnel_client-v1.3.0-linux-x86_64.tar.gz \
  99e764bb2c080f7a60c441b51ad75fa7ec00e6c8a80afe36030af37201ba32f7 client

go test -c -o "$work/panel.test" .
# The route exists only within the disposable namespace. No internet traffic is needed.
sudo unshare --net bash -euc '
  ip link set lo up
  ip addr add 192.0.0.9/32 dev lo
  export SATURN_TEST_ENDPOINT="$1/endpoint/trusttunnel_endpoint"
  export SATURN_TEST_CLIENT="$1/client/trusttunnel_client"
  export SATURN_TEST_TARGET_IP=192.0.0.9
  exec "$1/panel.test" -test.v
' _ "$work"
