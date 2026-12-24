#!/usr/bin/env bash
set -euo pipefail
PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
ZTEPLUS_ROOT="${ZTEPLUS_ROOT:-$(cd "${PLUGIN_DIR}/../.." && pwd)}"
ZTEPLUS_ROOT="$(cd "$ZTEPLUS_ROOT" && pwd)"
SIGN_KEY="${RPKG_KEY:-${RPKG_SIGN_KEY:-}}"
PUB_KEY="${RPKG_PUB:-${RPKG_PUB_KEY:-}}"
cd "$PLUGIN_DIR"
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off

MODE="standalone"
OUT_ARG=""
if [[ "${1:-}" == "--shared" ]]; then
  MODE="shared"
  OUT_ARG="${2:-}"
elif [[ "${1:-}" == "--all" ]]; then
  MODE="all"
  OUT_ARG="${2:-$PLUGIN_DIR/dist}"
elif [[ -n "${1:-}" ]]; then
  OUT_ARG="$1"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

(cd "$ZTEPLUS_ROOT/src/zteplus" && go build -mod=readonly -buildvcs=false -o "$tmp/rpkg" ./cmd/rpkg)

sign=()
pub=()
pypub=()
if [[ -n "$SIGN_KEY" ]]; then
  sign=(-key "$SIGN_KEY")
  pub=(-pub "${PUB_KEY:?}")
  pypub=(--pub "${PUB_KEY:?}")
fi

pack_and_verify() {
  local variant="$1"
  local pkg_dir="$2"
  local out_pkg="$3"
  mkdir -p "$(dirname "$out_pkg")"
  "$tmp/rpkg" lint -dir "$pkg_dir" >/dev/null
  "$tmp/rpkg" pack -dir "$pkg_dir" -format tar -out "$out_pkg" ${sign[@]+"${sign[@]}"} >/dev/null
  "$tmp/rpkg" verify -in "$out_pkg" ${pub[@]+"${pub[@]}"} >/dev/null
  python3 -IB "$ZTEPLUS_ROOT/tools/verify_rpkg.py" --in "$out_pkg" ${pypub[@]+"${pypub[@]}"} >/dev/null
  echo "Packed [$variant] $out_pkg ($(wc -c < "$out_pkg" | tr -d ' ') B) — Go & Python verified."
}

if [[ "$MODE" == "standalone" || "$MODE" == "all" ]]; then
  mkdir -p "$tmp/pkg/bin" "$tmp/pkg/scripts"
  cp manifest.json "$tmp/pkg/manifest.json"
  cp bin/run.sh "$tmp/pkg/bin/"
  cp scripts/status.sh "$tmp/pkg/scripts/"
  if [[ "$MODE" == "standalone" && -z "$OUT_ARG" ]]; then
    mkdir -p dist
    bin_out="dist/net-capture"
    out_standalone="dist/net-capture-arm64.rpkg"
  elif [[ "$MODE" == "all" ]]; then
    bin_out="$tmp/net-capture"
    out_standalone="$OUT_ARG/net-capture-arm64.rpkg"
  else
    bin_out="$tmp/net-capture"
    out_standalone="$OUT_ARG"
  fi
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$bin_out" ./cmd/net-capture
  cksum < "$bin_out" > "$tmp/pkg/bin/net-capture.cksum"
  xz -T1 -9e --lzma2=dict=2MiB --check=crc32 -c "$bin_out" > "$tmp/pkg/bin/net-capture.xz"
  pack_and_verify standalone "$tmp/pkg" "$out_standalone"
  echo "  payload: raw=$(wc -c < "$bin_out" | tr -d ' ') B, xz=$(wc -c < "$tmp/pkg/bin/net-capture.xz" | tr -d ' ') B"
fi

if [[ "$MODE" == "shared" || "$MODE" == "all" ]]; then
  mkdir -p "$tmp/shared/bin" "$tmp/shared/scripts"
  cp manifest.shared.json "$tmp/shared/manifest.json"
  cp bin/run.sh "$tmp/shared/bin/"
  cp scripts/status.sh "$tmp/shared/scripts/"
  if [[ "$MODE" == "all" ]]; then
    out_shared="$OUT_ARG/net-capture-arm64-shared.rpkg"
  else
    out_shared="${OUT_ARG:-dist/net-capture-arm64-shared.rpkg}"
  fi
  pack_and_verify shared "$tmp/shared" "$out_shared"
fi
