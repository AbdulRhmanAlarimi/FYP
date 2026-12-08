#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
ADB="$ANDROID_SDK/platform-tools/adb"
LOG_DIR="${LOG_DIR:-/tmp/fyp-demo}"
ANDROLAB_PORT="${ANDROLAB_PORT:-8888}"

echo "==> Stopping Android app / emulator..."
if [[ -x "$ADB" ]]; then
  "$ADB" shell am force-stop com.android.insecurebankv2 >/dev/null 2>&1 || true
  "$ADB" emu kill >/dev/null 2>&1 || true
fi

echo "==> Stopping AndroLabServer..."
if [[ -f "$LOG_DIR/androlabserver.pid" ]]; then
  kill "$(cat "$LOG_DIR/androlabserver.pid")" >/dev/null 2>&1 || true
  rm -f "$LOG_DIR/androlabserver.pid"
fi
if command -v lsof >/dev/null 2>&1; then
  lsof -tiTCP:"$ANDROLAB_PORT" -sTCP:LISTEN | xargs -r kill >/dev/null 2>&1 || true
fi

echo "==> Stopping SIEM backend stack..."
"$ROOT/backend/stop.sh" "$@"

echo "==> Done."
