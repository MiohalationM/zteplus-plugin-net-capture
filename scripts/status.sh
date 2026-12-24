#!/bin/sh
set -eu

LISTEN_ADDR="127.0.0.1:${RPKG_ADMIN_PORT:-9122}"

if [ -n "${RPKG_DEP_BIN:-}" ] && [ -x "$RPKG_DEP_BIN" ] && "$RPKG_DEP_BIN" --has net-capture >/dev/null 2>&1; then
  exec "$RPKG_DEP_BIN" net-capture --status --listen "$LISTEN_ADDR"
fi
if [ -n "${RPKG_BUILTIN_BOX:-}" ] && [ -x "$RPKG_BUILTIN_BOX" ] && "$RPKG_BUILTIN_BOX" --applet --has net-capture >/dev/null 2>&1; then
  exec "$RPKG_BUILTIN_BOX" --applet net-capture --status --listen "$LISTEN_ADDR"
fi
if [ -n "${RPKG_SHARED_BOX:-}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has net-capture >/dev/null 2>&1; then
  exec "$RPKG_SHARED_BOX" net-capture --status --listen "$LISTEN_ADDR"
fi

BIN="${RPKG_RUNTIME_DIR:-}/cache/net-capture"
if [ -z "${RPKG_RUNTIME_DIR:-}" ] || [ ! -x "$BIN" ]; then
  echo "服务未运行"
  exit 0
fi
exec "$BIN" --status --listen "$LISTEN_ADDR"
