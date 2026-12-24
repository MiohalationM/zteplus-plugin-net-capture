#!/bin/sh
set -eu
BIN="${RPKG_RUNTIME_DIR:-}/cache/net-capture"
if [ -z "${RPKG_RUNTIME_DIR:-}" ] || [ ! -x "$BIN" ]; then
  echo "服务未运行"
  exit 0
fi
exec "$BIN" --status
