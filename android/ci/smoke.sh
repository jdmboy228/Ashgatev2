#!/usr/bin/env bash
# Smoke test on an emulator (CI only): bash android/ci/smoke.sh APK OUTDIR
# Fake server only: a documentation name and made-up keys; nothing connects anywhere.
set -euo pipefail
APK=$1
OUT=$2
PKG=io.ashgate.android
HERE=$(dirname "$0")
mkdir -p "$OUT"

LINK='vless://11111111-2222-4333-8444-555555555555@server.example:8443?type=xhttp&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab12&sni=www.example.org&fp=chrome'

LOCATE_ATTEMPTS=${SMOKE_LOCATE_ATTEMPTS:-20}
LOCATE_SLEEP=${SMOKE_LOCATE_SLEEP:-1}
POST_ACTION_SLEEP=${SMOKE_ACTION_SLEEP:-1}
STATE_WAIT_SLEEP=${SMOKE_STATE_SLEEP:-2}
XML_MAX_AGE=${SMOKE_XML_MAX_AGE:-30}
MONKEY_EVENTS=${SMOKE_MONKEY_EVENTS:-1500}
PYTHON=${SMOKE_PYTHON:-python3}

require_device() {
  local state
  if ! state=$(adb get-state 2>&1); then
    fail "adb device unavailable: $state"
  fi
  state=$(printf '%s' "$state" | tr -d '\r\n')
  if [ "$state" != "device" ]; then
    fail "adb device state is «$state», expected «device»"
  fi
}

dump() {
  # Remove any stale local and remote dump before capturing a fresh hierarchy.
  rm -f "$OUT/ui.xml"
  adb shell rm -f /sdcard/ui.xml >/dev/null 2>&1 || return 1
  if ! adb shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1; then
    return 1
  fi
  if ! adb pull /sdcard/ui.xml "$OUT/ui.xml" >/dev/null 2>&1; then
    rm -f "$OUT/ui.xml"
    return 1
  fi
  if [ ! -s "$OUT/ui.xml" ]; then
    rm -f "$OUT/ui.xml"
    return 1
  fi
  return 0
}

shot() {
  adb exec-out screencap -p >"$OUT/$1.png" 2>/dev/null || true
}

fail() {
  echo "::error::$1" >&2
  shot failure
  adb logcat -d >"$OUT/logcat.txt" 2>/dev/null || true
  exit 1
}

# При любой неожиданной ошибке (например, падении adb install) сохраняем скриншот и logcat.
trap 'shot failure; adb logcat -d >"$OUT/logcat.txt" 2>/dev/null || true' ERR

# locate BY VALUE: waits up to LOCATE_ATTEMPTS ticks for the view, prints "x y".
locate() {
  local xy rc dump_failures=0
  for _ in $(seq 1 "$LOCATE_ATTEMPTS"); do
    if ! dump; then
      dump_failures=$((dump_failures + 1))
      if [ "$dump_failures" -ge 3 ]; then
        require_device
      fi
      sleep "$LOCATE_SLEEP"
      continue
    fi
    dump_failures=0
    rc=0
    xy=$("$PYTHON" "$HERE/ui.py" --max-age "$XML_MAX_AGE" "$OUT/ui.xml" "$1" "$2") || rc=$?
    if [ "$rc" -eq 0 ]; then
      echo "$xy"
      return 0
    fi
    if [ "$rc" -ge 2 ]; then
      fail "ui.py failed to read fresh UI dump (rc=$rc)"
    fi
    sleep "$LOCATE_SLEEP"
  done
  require_device
  return 1
}

tap() {
  local xy
  xy=$(locate "$1" "$2") || fail "no view with $1 «$2»"
  # shellcheck disable=SC2086
  adb shell input tap $xy
  sleep "$POST_ACTION_SLEEP"
}

screen_size() {
  local raw size w h
  if ! raw=$(adb shell wm size 2>&1); then
    fail "adb shell wm size failed: $raw"
  fi
  size=$(printf '%s\n' "$raw" | tr -d '\r' | awk '{print $NF}' | tail -n 1)
  w=${size%x*}
  h=${size#*x}
  case "$w:$h" in
    ''|*[^0-9:]*)
      fail "unexpected wm size output: $raw"
      ;;
  esac
  if [ -z "$w" ] || [ -z "$h" ] || [ "$w" -le 0 ] || [ "$h" -le 0 ]; then
    fail "invalid wm size dimensions: $raw"
  fi
  echo "$w $h"
}

# tap_below BY VALUE: like tap, but scrolls the screen up if the view is
# under the fold (short emulator screen).
tap_below() {
  local xy rc w h
  for _ in 1 2 3 4; do
    if dump; then
      rc=0
      xy=$("$PYTHON" "$HERE/ui.py" --max-age "$XML_MAX_AGE" "$OUT/ui.xml" "$1" "$2") || rc=$?
      if [ "$rc" -eq 0 ]; then
        # shellcheck disable=SC2086
        adb shell input tap $xy
        sleep "$POST_ACTION_SLEEP"
        return 0
      fi
      if [ "$rc" -ge 2 ]; then
        fail "ui.py failed to read fresh UI dump (rc=$rc)"
      fi
    else
      require_device
    fi
    read -r w h < <(screen_size)
    adb shell input swipe $((w / 2)) $((h * 6 / 10)) $((w / 2)) $((h * 3 / 10)) 300
    sleep "$POST_ACTION_SLEEP"
  done
  fail "no view with $1 «$2», even after scrolling"
}

# Back to the top of a scrolled screen.
scroll_top() {
  local w h
  read -r w h < <(screen_size)
  for _ in 1 2; do
    adb shell input swipe $((w / 2)) $((h * 3 / 10)) $((w / 2)) $((h * 7 / 10)) 300
  done
  sleep "$POST_ACTION_SLEEP"
}

expect() {
  locate "$1" "$2" >/dev/null || fail "expected $1 «$2» on screen"
}

no_crash() {
  local crash_log="$OUT/crash-check.txt"
  local crash_err="$OUT/crash-check.err"
  if ! adb logcat -d -b crash >"$crash_log" 2>"$crash_err"; then
    fail "adb logcat -d -b crash failed: $(cat "$crash_err")"
  fi
  if grep -q "$PKG" "$crash_log"; then
    cp "$crash_log" "$OUT/crash.txt"
    fail "the app crashed: see crash.txt"
  fi
}

require_device
adb install -r "$APK"
# The VPN consent dialog cannot be tapped reliably; grant it the way the
# dialog would. На API 33+ заранее выдаём право уведомлений, чтобы системный диалог не перекрыл UI.
adb shell appops set "$PKG" ACTIVATE_VPN allow
adb shell pm grant "$PKG" android.permission.POST_NOTIFICATIONS 2>/dev/null || require_device
adb logcat -c
adb logcat -b crash -c 2>/dev/null || require_device

adb shell am start -W -n "$PKG/.MainActivity"
expect text "ОТКЛЮЧЕНО"
expect text "Туннель выключен"
shot 1-main-off

# A profile: Профиль → Добавить профиль → type the link → Разобрать → Сохранить.
tap_below text "Профиль"
expect text "Профили"
tap text "Добавить профиль"
tap id "$PKG:id/link"
adb shell "input text '$LINK'"
# Hide the soft keyboard if it is up (BACK without it would close the form).
ime_dump=$(adb shell dumpsys input_method)
if printf '%s\n' "$ime_dump" | grep -q "mInputShown=true"; then
  adb shell input keyevent KEYCODE_BACK
  sleep "$POST_ACTION_SLEEP"
fi
# Material buttons are all caps on screen ("РАЗОБРАТЬ", "СОХРАНИТЬ"), so go by id.
# Both may be under the fold on the short emulator screen while the keyboard is up.
tap_below id "$PKG:id/parse_link"
tap_below id "$PKG:id/save"
expect text "server.example"
shot 2-profiles
adb shell input keyevent KEYCODE_BACK

# An app: Приложения → the first one in the list.
tap_below text "Приложения"
expect text "Через туннель идут только отмеченные"
tap id "$PKG:id/name"
shot 3-apps
adb shell input keyevent KEYCODE_BACK

# Connect to the fake VLESS server: the VPN interface comes up (blocking leaks),
# and the screen reports the connection failure instead of «Туннель включён».
scroll_top
tap text "Подключить"
expect text "НЕТ СОЕДИНЕНИЯ"
expect text "Выбранные приложения без сети"
sleep "$STATE_WAIT_SLEEP"
ip_addr_out=$(adb shell ip addr)
if ! printf '%s\n' "$ip_addr_out" | grep -q "10.111.222.1"; then
  fail "no VPN interface with 10.111.222.1"
fi
shot 4-main-blocked
no_crash

# Disconnect: the interface goes away.
tap text "Отключить"
expect text "ОТКЛЮЧЕНО"
sleep "$STATE_WAIT_SLEEP"
ip_addr_out=$(adb shell ip addr)
if printf '%s\n' "$ip_addr_out" | grep -q "10.111.222.1"; then
  fail "the VPN interface stayed after «Отключить»"
fi
shot 5-main-off-again
no_crash

# Random taps and swipes inside the app (no system keys, no app switching).
monkey_rc=0
adb shell monkey -p "$PKG" --pct-syskeys 0 --pct-appswitch 0 --throttle 100 -s 42 -v "$MONKEY_EVENTS" >"$OUT/monkey.txt" 2>&1 || monkey_rc=$?
if grep -qE "CRASH|ANR in|Monkey aborted" "$OUT/monkey.txt"; then
  fail "monkey found a crash or ANR: see monkey.txt"
fi
if [ "$monkey_rc" -ne 0 ]; then
  fail "monkey exited with status $monkey_rc: see monkey.txt"
fi
if ! grep -q "Monkey finished" "$OUT/monkey.txt"; then
  fail "monkey did not finish cleanly: see monkey.txt"
fi
no_crash
echo "smoke test passed"
