#!/usr/bin/env bash
set -euo pipefail
PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
ZTEPLUS_ROOT="${ZTEPLUS_ROOT:-$(cd "${PLUGIN_DIR}/../.." && pwd)}"
ZTEPLUS_ROOT=$(cd "$ZTEPLUS_ROOT" && pwd)
cd "$PLUGIN_DIR"
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/pkg/bin" "$tmp/pkg/scripts" dist
cp manifest.json "$tmp/pkg/"
cp bin/run.sh "$tmp/pkg/bin/"
cp scripts/status.sh "$tmp/pkg/scripts/"
(cd "$ZTEPLUS_ROOT/src/zteplus" && go build -mod=readonly -buildvcs=false -o "$tmp/rpkg" ./cmd/rpkg)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o dist/net-capture ./cmd/net-capture
cksum <dist/net-capture >"$tmp/pkg/bin/net-capture.cksum"
xz -T1 -9e --lzma2=dict=2MiB --check=crc32 -c dist/net-capture >"$tmp/pkg/bin/net-capture.xz"
out=dist/net-capture-arm64.rpkg
sign=()
pub=()
pypub=()
if [[ -n ${RPKG_SIGN_KEY:-} ]]; then
  sign=(-key "$RPKG_SIGN_KEY")
  pub=(-pub "${RPKG_PUB_KEY:?}")
  pypub=(--pub "${RPKG_PUB_KEY:?}")
fi
"$tmp/rpkg" lint -dir "$tmp/pkg"
"$tmp/rpkg" pack -dir "$tmp/pkg" -format tar -out "$out" ${sign[@]+"${sign[@]}"}
"$tmp/rpkg" verify -in "$out" ${pub[@]+"${pub[@]}"}
python3 -IB "$ZTEPLUS_ROOT/tools/verify_rpkg.py" --in "$out" ${pypub[@]+"${pypub[@]}"}
wc -c dist/net-capture "$tmp/pkg/bin/net-capture.xz" "$out"
