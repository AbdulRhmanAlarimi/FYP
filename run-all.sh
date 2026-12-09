#!/usr/bin/env bash
# Demo / evaluation environment launcher.
# Every long-running service runs under a supervisor loop that restarts it if it
# exits or crashes. The script ignores SIGHUP so closing the terminal does not
# stop the stack. Transient failures are logged and the script keeps going.
set -uo pipefail

trap '' HUP   # survive terminal close / SSH disconnect

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
EMULATOR="$ANDROID_SDK/emulator/emulator"
ADB="$ANDROID_SDK/platform-tools/adb"
AVD_NAME="${AVD_NAME:-AndroGOAT}"
APK_PATH="$ROOT/Android-InsecureBankv2-master/InsecureBankv2.apk"
PKG="com.android.insecurebankv2"
ACTIVITY="com.android.insecurebankv2/.LoginActivity"
LOG_DIR="${LOG_DIR:-/tmp/fyp-demo}"
ANDROLAB_DIR="$ROOT/Android-InsecureBankv2-master/AndroLabServer"
ANDROLAB_PORT="${ANDROLAB_PORT:-8888}"
APPIUM_PORT="${APPIUM_PORT:-4723}"
SIEM_MODE="${SIEM_MODE:-grafana}"
WATCHDOG_APP="${WATCHDOG_APP:-1}"       # 1 = relaunch the app if it dies
BOOT_TIMEOUT="${BOOT_TIMEOUT:-300}"

mkdir -p "$LOG_DIR"

export ANDROID_HOME="$ANDROID_SDK"
export ANDROID_SDK_ROOT="$ANDROID_SDK"
export PATH="$ANDROID_SDK/platform-tools:$ANDROID_SDK/emulator:$ANDROID_SDK/cmdline-tools/latest/bin:$PATH"

log() { echo "[$(date '+%H:%M:%S')] $*"; }

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command not found: $1" >&2
    exit 1
  fi
}

port_in_use() {
  if command -v lsof >/dev/null 2>&1; then
    lsof -tiTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
  else
    ss -ltn "sport = :$1" 2>/dev/null | grep -q ":$1"
  fi
}

wait_port() { # port label timeout_s
  local port="$1" label="$2" tries=$(( $3 / 2 ))
  while (( tries-- > 0 )); do
    if port_in_use "$port"; then
      log "$label ready on :$port"
      return 0
    fi
    sleep 2
  done
  log "warning: $label not listening on :$port after $3s (see $LOG_DIR)"
  return 1
}

# supervise <name> <workdir> <cmd...>
# Runs the command in a detached loop: if it exits for any reason, it is
# restarted after 3 seconds. The loop itself never exits on a child failure.
supervise() {
  local name="$1" workdir="$2"
  shift 2
  local logfile="$LOG_DIR/$name.log"
  (
    trap '' HUP
    set +e
    cd "$workdir" || exit 1
    while true; do
      echo "[$(date -Is)] start: $*" >>"$logfile"
      "$@" >>"$logfile" 2>&1 </dev/null
      local rc=$?
      echo "[$(date -Is)] $name exited (rc=$rc), restarting in 3s" >>"$logfile"
      sleep 3
    done
  ) &
  local pid=$!
  echo "$pid" >"$LOG_DIR/$name.supervisor.pid"
  disown "$pid" 2>/dev/null || true
  log "$name supervised (pid $pid, log $logfile)"
}

# Relaunch the app if it is not running. Optional: the evaluation also
# terminates and restarts the app itself, so this may relaunch it mid-run.
watch_app() {
  (
    trap '' HUP
    set +e
    while true; do
      sleep 20
      if ! "$ADB" shell pidof "$PKG" >/dev/null 2>&1; then
        echo "[$(date -Is)] $PKG not running, relaunching" >>"$LOG_DIR/app-watchdog.log"
        "$ADB" shell am start -n "$ACTIVITY" >/dev/null 2>&1
      fi
    done
  ) &
  local pid=$!
  disown "$pid" 2>/dev/null || true
  log "app watchdog running (pid $pid)"
}

require_cmd docker
require_cmd python3

if [[ ! -x "$EMULATOR" ]]; then
  echo "error: emulator not found at $EMULATOR" >&2
  exit 1
fi
if [[ ! -x "$ADB" ]]; then
  echo "error: adb not found at $ADB" >&2
  exit 1
fi

log "==> [1/6] Starting SIEM backend + Grafana (mode: $SIEM_MODE)..."
"$ROOT/backend/start.sh" "$SIEM_MODE" || log "warning: backend/start.sh exited non-zero; continuing"

log "==> [2/6] Starting AndroLabServer on port $ANDROLAB_PORT..."
if [[ ! -d "$ANDROLAB_DIR/.venv" ]]; then
  python3 -m venv "$ANDROLAB_DIR/.venv" || log "warning: could not create venv"
fi
"$ANDROLAB_DIR/.venv/bin/python" -m pip install --quiet --upgrade pip >/dev/null 2>&1 || true
"$ANDROLAB_DIR/.venv/bin/python" -m pip install --quiet flask sqlalchemy simplejson cheroot >/dev/null 2>&1 || \
  log "warning: pip install for AndroLabServer failed"
if port_in_use "$ANDROLAB_PORT"; then
  log "AndroLabServer already listening on :$ANDROLAB_PORT, not starting another"
else
  supervise androlabserver "$ANDROLAB_DIR" "$ANDROLAB_DIR/.venv/bin/python" app.py --port "$ANDROLAB_PORT"
  wait_port "$ANDROLAB_PORT" "AndroLabServer" 60
fi

log "==> [3/6] Starting Appium and emulator ($AVD_NAME)..."
if port_in_use "$APPIUM_PORT"; then
  log "Appium already listening on :$APPIUM_PORT"
elif command -v appium >/dev/null 2>&1; then
  supervise appium "$ROOT" appium
  wait_port "$APPIUM_PORT" "Appium" 60
else
  log "warning: appium not on PATH; the evaluation needs it on :$APPIUM_PORT"
fi

if "$ADB" devices | awk 'NR>1 && $2=="device"{found=1} END{exit !found}'; then
  log "Emulator/device already connected, skipping boot."
else
  supervise emulator "$ROOT" "$EMULATOR" -avd "$AVD_NAME" -no-snapshot-load -no-snapshot-save -netdelay none -netspeed full
fi

log "==> [4/6] Waiting for emulator to boot (timeout ${BOOT_TIMEOUT}s)..."
"$ADB" wait-for-device
boot_waited=0
until [[ "$("$ADB" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == "1" ]]; do
  if (( boot_waited >= BOOT_TIMEOUT )); then
    log "warning: emulator did not report boot completed within ${BOOT_TIMEOUT}s; continuing"
    break
  fi
  sleep 3
  boot_waited=$(( boot_waited + 3 ))
done
"$ADB" shell input keyevent 82 >/dev/null 2>&1 || true
log "Emulator ready."

log "==> [5/6] Compiling APK..."
"$ROOT/compile-apk.sh" || log "warning: compile-apk.sh failed; using the existing APK"

log "==> [6/6] Installing and launching APK..."
installed=0
for attempt in 1 2 3; do
  if "$ADB" install -r "$APK_PATH"; then
    installed=1
    break
  fi
  log "install attempt $attempt failed, retrying in 5s"
  sleep 5
done
(( installed )) || log "warning: APK install failed after 3 attempts"

# The evaluation reads alerts through 'run-as', which only works on debuggable builds.
if ! "$ADB" shell run-as "$PKG" true >/dev/null 2>&1; then
  log "warning: $PKG is not debuggable; 'run-as' fails and the RASP evaluation will skip every session. Install app-debug.apk instead."
fi

"$ADB" shell am start -n "$ACTIVITY" >/dev/null 2>&1 || log "warning: could not launch $PKG"

if [[ "$WATCHDOG_APP" == "1" ]]; then
  watch_app
fi

log "==> Opening Grafana..."
if command -v xdg-open >/dev/null 2>&1; then
  xdg-open "http://127.0.0.1:3000" >/dev/null 2>&1 || true
fi

echo
echo "============================================================"
echo "  Demo environment is running (services are supervised)"
echo "============================================================"
echo "  Grafana:        http://127.0.0.1:3000  (admin / admin)"
echo "  SIEM API:       http://127.0.0.1:8000/docs"
echo "  AndroLabServer: http://127.0.0.1:${ANDROLAB_PORT}"
echo "  Appium:         http://127.0.0.1:${APPIUM_PORT}"
echo "  Emulator AVD:   ${AVD_NAME}"
echo "  App package:    ${PKG}"
echo "  Logs:           ${LOG_DIR}"
echo "  Stop:           kill \$(cat ${LOG_DIR}/*.supervisor.pid)"
echo "============================================================"
