#!/bin/sh
set -eu
umask 077
cd "${RPKG_PKG_DIR:?}/bin"
cache_dir="${RPKG_RUNTIME_DIR:?}/cache"
mkdir -p "$cache_dir"
dst="$cache_dir/net-capture"
tmp="$dst.tmp.$$"
trap 'rm -f "$tmp"' EXIT

try_xz() {
  "$@" net-capture.xz > "$tmp" 2>/dev/null && [ -s "$tmp" ]
}

decompress_xz() {
  try_xz xzcat || try_xz xz -dc || try_xz unxz -c ||
    try_xz busybox xzcat || try_xz /lxc/lxclower/bin/busybox xzcat ||
    try_xz /bin/busybox xzcat
}

has_cksum=0
if command -v cksum >/dev/null 2>&1; then
  has_cksum=1
fi

need_unpack=1
if [ -x "$dst" ] && [ -s "$dst" ]; then
  if [ "$has_cksum" -eq 1 ]; then
    if [ "$(cksum < "$dst")" = "$(cat net-capture.cksum)" ]; then
      need_unpack=0
    fi
  else
    need_unpack=0
  fi
fi

if [ "$need_unpack" -eq 1 ]; then
  rm -f "$tmp"
  if ! decompress_xz; then
    rm -f "$tmp"
    echo "net-capture: unable to decompress net-capture.xz" >&2
    exit 1
  fi
  if [ "$has_cksum" -eq 1 ]; then
    test "$(cksum < "$tmp")" = "$(cat net-capture.cksum)"
  fi
  chmod 700 "$tmp"
  mv -f "$tmp" "$dst"
fi

export GOMEMLIMIT=42MiB GOMAXPROCS=1
exec "$dst"
