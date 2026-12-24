#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off
unset RPKG_SIGN_KEY RPKG_PUB_KEY
for f in bin/*.sh scripts/*.sh; do sh -n "$f"; done
for f in *.sh; do bash -n "$f"; done
node --check cmd/net-capture/web/app.js
test -z "$(gofmt -l cmd)"
go vet ./...
CGO_ENABLED=1 go test -race -count=1 ./...
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Validate cache creation, reuse, repair and checksum rejection with a local stub.
mkdir -p "$tmp/pkg/bin" "$tmp/run" "$tmp/data"
cp bin/run.sh "$tmp/pkg/bin/"
printf '%s\n' '#!/bin/sh' 'echo ready' > "$tmp/stub"
xz -c "$tmp/stub" > "$tmp/pkg/bin/net-capture.xz"
cksum < "$tmp/stub" > "$tmp/pkg/bin/net-capture.cksum"
run_stub() {
  RPKG_PKG_DIR="$tmp/pkg" RPKG_RUNTIME_DIR="$tmp/run" RPKG_DATA_DIR="$tmp/data" sh "$tmp/pkg/bin/run.sh"
}
test "$(run_stub)" = ready
test "$(run_stub)" = ready
printf broken > "$tmp/run/cache/net-capture"
test "$(run_stub)" = ready
printf invalid > "$tmp/pkg/bin/net-capture.cksum"
if run_stub; then exit 1; fi
cmp "$tmp/stub" "$tmp/run/cache/net-capture"
test -z "$(ls -A "$tmp/data")"
bash pack.sh
cp dist/net-capture-arm64.rpkg "$tmp/"
bash pack.sh
cmp dist/net-capture-arm64.rpkg "$tmp/net-capture-arm64.rpkg"
echo '两次打包逐字节一致'
