#!/usr/bin/env bash
set -euo pipefail
PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
ZTEPLUS_ROOT="${ZTEPLUS_ROOT:-$(cd "${PLUGIN_DIR}/../.." && pwd)}"
ZTEPLUS_ROOT="$(cd "$ZTEPLUS_ROOT" && pwd)"
cd "$PLUGIN_DIR"
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off
unset RPKG_SIGN_KEY RPKG_PUB_KEY RPKG_KEY RPKG_PUB
for f in bin/*.sh scripts/*.sh; do sh -n "$f"; done
for f in *.sh; do bash -n "$f"; done
node --check applet/web/app.js
test -z "$(gofmt -l .)"
go vet ./...
CGO_ENABLED=1 go test -race -count=1 ./...
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# Validate thin-shell failure when payload and shared runtimes are absent.
mkdir -p "$tmp/thin/bin" "$tmp/thin-run"
cp bin/run.sh "$tmp/thin/bin/"
if RPKG_PKG_DIR="$tmp/thin" RPKG_RUNTIME_DIR="$tmp/thin-run" sh "$tmp/thin/bin/run.sh" >/dev/null 2>&1; then
  echo "run.sh unexpectedly succeeded without payload or shared box" >&2
  exit 1
fi
# Validate cache creation, reuse, repair and checksum rejection with a local stub.
mkdir -p "$tmp/pkg/bin" "$tmp/run" "$tmp/data"
cp bin/run.sh "$tmp/pkg/bin/"
printf '%s\n' '#!/bin/sh' 'echo ready' > "$tmp/stub"
xz -c "$tmp/stub" > "$tmp/pkg/bin/net-capture.xz"
cksum < "$tmp/stub" > "$tmp/pkg/bin/net-capture.cksum"
run_stub() {
  RPKG_PKG_DIR="$tmp/pkg" RPKG_RUNTIME_DIR="$tmp/run" sh "$tmp/pkg/bin/run.sh"
}
test "$(run_stub)" = ready
test "$(run_stub)" = ready
printf broken > "$tmp/run/cache/net-capture"
test "$(run_stub)" = ready
printf invalid > "$tmp/pkg/bin/net-capture.cksum"
if run_stub; then exit 1; fi
cmp "$tmp/stub" "$tmp/run/cache/net-capture"
test -z "$(ls -A "$tmp/data")"
mkdir -p "$tmp/out-1" "$tmp/out-2"
ZTEPLUS_ROOT="$ZTEPLUS_ROOT" bash pack.sh --all "$tmp/out-1"
ZTEPLUS_ROOT="$ZTEPLUS_ROOT" bash pack.sh --all "$tmp/out-2"
for name in net-capture-arm64.rpkg net-capture-arm64-shared.rpkg; do
  cmp "$tmp/out-1/$name" "$tmp/out-2/$name"
done
echo '双变体两次打包逐字节一致'
