#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN_DIR="${SATURN_BIN_DIR:-$ROOT/../../saturn/target/release}"
export SATURN_TEST_ENDPOINT="${SATURN_TEST_ENDPOINT:-$BIN_DIR/saturn-server}"
export SATURN_TEST_CLIENT="${SATURN_TEST_CLIENT:-$BIN_DIR/saturn-client}"
export SATURN_TEST_TARGET_IP="${SATURN_TEST_TARGET_IP:-127.0.0.2}"
cd "$ROOT"
go test -v -count=1 ./...
