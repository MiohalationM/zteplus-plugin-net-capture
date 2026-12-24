#!/bin/sh
set -eu
umask 077

SCRIPT_DIR="${0%/*}"
if [ "${SCRIPT_DIR}" = "$0" ]; then SCRIPT_DIR="."; fi
PKG_DIR="${RPKG_PKG_DIR:-$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)}"
LISTEN_ADDR="127.0.0.1:${RPKG_ADMIN_PORT:-9122}"

# 1. Prefer RPKG v1.1 requires_pkg runtime binary (zteplus-box).
if [ -n "${RPKG_DEP_BIN:-}" ] && [ -x "$RPKG_DEP_BIN" ] && "$RPKG_DEP_BIN" --has net-capture >/dev/null 2>&1; then
  export GOMEMLIMIT="${GOMEMLIMIT:-42MiB}" GOMAXPROCS="${GOMAXPROCS:-1}"
  exec "$RPKG_DEP_BIN" net-capture --listen "$LISTEN_ADDR"
fi
# 2. Prefer compact host binary with built-in pure-stdlib applets.
if [ -n "${RPKG_BUILTIN_BOX:-}" ] && [ -x "$RPKG_BUILTIN_BOX" ] && "$RPKG_BUILTIN_BOX" --applet --has net-capture >/dev/null 2>&1; then
  export GOMEMLIMIT="${GOMEMLIMIT:-42MiB}" GOMAXPROCS="${GOMAXPROCS:-1}"
  exec "$RPKG_BUILTIN_BOX" --applet net-capture --listen "$LISTEN_ADDR"
fi
# 3. Prefer host-provided shared multi-call binary.
if [ -n "${RPKG_SHARED_BOX:-}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has net-capture >/dev/null 2>&1; then
  export GOMEMLIMIT="${GOMEMLIMIT:-42MiB}" GOMAXPROCS="${GOMAXPROCS:-1}"
  exec "$RPKG_SHARED_BOX" net-capture --listen "$LISTEN_ADDR"
fi

# 4. Standalone fallback: decompress bin/net-capture.xz into tmpfs cache.
src="${PKG_DIR}/bin/net-capture.xz"
if [ ! -f "$src" ]; then
  echo "net-capture: missing payload ${src} (thin-shell package requires zteplus-box runtime or ZTEPlus v2.1+ built-in runtime)" >&2
  exit 1
fi

cd "${PKG_DIR}/bin"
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

stamp_file="$cache_dir/net-capture.stamp"
calc_stamp() {
  for sum in sha256sum md5sum; do
    if line="$("$sum" < "$1" 2>/dev/null)" && [ -n "$line" ]; then
      printf '%s\n' "${line%% *}"
      return 0
    fi
  done
  return 1
}

has_cksum=0
if command -v cksum >/dev/null 2>&1; then
  has_cksum=1
fi

pkg_stamp=""
if [ "$has_cksum" -eq 0 ]; then
  pkg_stamp="$(calc_stamp net-capture.xz || true)"
fi

need_unpack=1
if [ -x "$dst" ] && [ -s "$dst" ]; then
  if [ "$has_cksum" -eq 1 ]; then
    if [ "$(cksum < "$dst")" = "$(cat net-capture.cksum)" ]; then
      need_unpack=0
    fi
  elif [ -n "$pkg_stamp" ] && [ -f "$stamp_file" ] && [ "$(cat "$stamp_file" 2>/dev/null || true)" = "$pkg_stamp" ]; then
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
  if [ "$has_cksum" -eq 0 ]; then
    if [ -n "$pkg_stamp" ]; then
      printf '%s\n' "$pkg_stamp" > "$stamp_file"
    else
      rm -f "$stamp_file"
    fi
  fi
fi

export GOMEMLIMIT="${GOMEMLIMIT:-42MiB}" GOMAXPROCS="${GOMAXPROCS:-1}"
exec "$dst" --listen "$LISTEN_ADDR"
