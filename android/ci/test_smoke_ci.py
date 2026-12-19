#!/usr/bin/env python3
"""Unit tests for android/ci/ui.py and android/ci/smoke.sh (A24).

Verifies that disconnected devices, stale/corrupt UI XML dumps, and failed
Monkey runs always fail the smoke test instead of passing silently.
"""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

CI_DIR = Path(__file__).resolve().parent
UI_PY = CI_DIR / "ui.py"
SMOKE_SH = CI_DIR / "smoke.sh"

SAMPLE_XML = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node text="ОТКЛЮЧЕНО" resource-id="io.ashgate.android:id/status" bounds="[10,20][110,80]" />
  <node text="Туннель выключен" resource-id="io.ashgate.android:id/sub" bounds="[10,90][210,130]" />
  <node text="Профиль" bounds="[10,140][210,180]" />
  <node text="Профили" bounds="[10,140][210,180]" />
  <node text="Добавить профиль" bounds="[10,140][210,180]" />
  <node text="" resource-id="io.ashgate.android:id/link" bounds="[10,140][210,180]" />
  <node text="РАЗОБРАТЬ" resource-id="io.ashgate.android:id/parse_link" bounds="[10,140][210,180]" />
  <node text="" resource-id="io.ashgate.android:id/save" bounds="[10,140][210,180]" />
  <node text="server.example" bounds="[10,140][210,180]" />
  <node text="Приложения" bounds="[10,140][210,180]" />
  <node text="Через туннель идут только отмеченные" bounds="[10,140][210,180]" />
  <node text="" resource-id="io.ashgate.android:id/name" bounds="[10,140][210,180]" />
  <node text="Подключить" bounds="[300,100][500,200]" />
  <node text="НЕТ СОЕДИНЕНИЯ" bounds="[10,140][210,180]" />
  <node text="Выбранные приложения без сети" bounds="[10,140][210,180]" />
  <node text="Отключить" bounds="[600,100][800,200]" />
</hierarchy>
"""


def find_bash():
    for candidate in (
        shutil.which("bash"),
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
    ):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


class UiPyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ashgate-ui-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_ui(self, *args):
        return subprocess.run(
            [sys.executable, str(UI_PY), *args],
            capture_output=True,
            text=True,
        )

    def test_finds_view_by_text_and_id(self):
        xml_file = self.tmp / "ui.xml"
        xml_file.write_text(SAMPLE_XML, encoding="utf-8")

        res_text = self.run_ui("--max-age", "30", str(xml_file), "text", "ОТКЛЮЧЕНО")
        self.assertEqual(res_text.returncode, 0, res_text.stderr)
        self.assertEqual(res_text.stdout.strip(), "60 50")

        res_id = self.run_ui("--max-age", "30", str(xml_file), "id", "io.ashgate.android:id/sub")
        self.assertEqual(res_id.returncode, 0, res_id.stderr)
        self.assertEqual(res_id.stdout.strip(), "110 110")

    def test_missing_view_exits_1(self):
        xml_file = self.tmp / "ui.xml"
        xml_file.write_text(SAMPLE_XML, encoding="utf-8")

        res = self.run_ui(str(xml_file), "text", "NON_EXISTENT")
        self.assertEqual(res.returncode, 1)

    def test_missing_or_corrupt_or_empty_xml_exits_2(self):
        missing = self.tmp / "missing.xml"
        self.assertEqual(self.run_ui(str(missing), "text", "ОТКЛЮЧЕНО").returncode, 2)

        empty = self.tmp / "empty.xml"
        empty.write_text("", encoding="utf-8")
        self.assertEqual(self.run_ui(str(empty), "text", "ОТКЛЮЧЕНО").returncode, 2)

        corrupt = self.tmp / "corrupt.xml"
        corrupt.write_text("<hierarchy><node", encoding="utf-8")
        self.assertEqual(self.run_ui(str(corrupt), "text", "ОТКЛЮЧЕНО").returncode, 2)

    def test_stale_xml_rejected_with_exit_2(self):
        xml_file = self.tmp / "ui.xml"
        xml_file.write_text(SAMPLE_XML, encoding="utf-8")
        old_time = time.time() - 120.0
        os.utime(xml_file, (old_time, old_time))

        res = self.run_ui("--max-age", "30", str(xml_file), "text", "ОТКЛЮЧЕНО")
        self.assertEqual(res.returncode, 2)
        self.assertIn("stale", res.stderr)

    def test_invalid_bounds_and_mode_exit_2(self):
        bad_bounds = self.tmp / "bad.xml"
        bad_bounds.write_text('<hierarchy><node text="X" bounds="broken"/></hierarchy>', encoding="utf-8")
        self.assertEqual(self.run_ui(str(bad_bounds), "text", "X").returncode, 2)
        self.assertEqual(self.run_ui(str(bad_bounds), "xpath", "X").returncode, 2)


class SmokeShTests(unittest.TestCase):
    def setUp(self):
        self.bash = find_bash()
        if not self.bash:
            self.skipTest("bash not available")
        self.tmp = Path(tempfile.mkdtemp(prefix="ashgate-smoke-test-"))
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir()
        self.out_dir = self.tmp / "out"
        self.out_dir.mkdir()
        self.apk = self.tmp / "fake.apk"
        self.apk.write_bytes(b"fake-apk")
        self.xml_fixture = self.tmp / "fixture.xml"
        self.xml_fixture.write_text(SAMPLE_XML, encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_fake_adb(self, body: str):
        adb_path = self.bin_dir / "adb"
        adb_path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8", newline="\n")
        adb_path.chmod(adb_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def run_smoke(self, extra_env=None):
        env = os.environ.copy()
        path_sep = os.pathsep
        env["PATH"] = str(self.bin_dir) + path_sep + env.get("PATH", "")
        env["SMOKE_LOCATE_ATTEMPTS"] = "2"
        env["SMOKE_LOCATE_SLEEP"] = "0"
        env["SMOKE_ACTION_SLEEP"] = "0"
        env["SMOKE_STATE_SLEEP"] = "0"
        env["SMOKE_MONKEY_EVENTS"] = "10"
        env["SMOKE_PYTHON"] = sys.executable
        env["FIXTURE_XML"] = str(self.xml_fixture)
        env["STATE_DIR"] = str(self.tmp)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [self.bash, str(SMOKE_SH), str(self.apk), str(self.out_dir)],
            capture_output=True,
            text=True,
            env=env,
        )

    def happy_adb_body(self, override_snippet: str = "") -> str:
        return f"""
set -euo pipefail
{override_snippet}
case "${{1:-}}" in
  get-state)
    echo "device"
    ;;
  install)
    echo "Success"
    ;;
  pull)
    cp "$FIXTURE_XML" "$3"
    ;;
  logcat)
    exit 0
    ;;
  exec-out)
    printf 'PNG'
    ;;
  shell)
    shift
    case "${{1:-}}" in
      ip)
        if [ -f "$STATE_DIR/vpn_on" ]; then
          echo "inet 10.111.222.1/30 scope global tun0"
        else
          echo "inet 127.0.0.1/8 scope host lo"
        fi
        ;;
      wm)
        echo "Physical size: 1080x1920"
        ;;
      dumpsys)
        echo "mInputShown=false"
        ;;
      monkey)
        echo "// Monkey finished"
        ;;
      input)
        if [ "${{2:-}}" = "tap" ]; then
          if [ "${{3:-}}" = "400" ] && [ "${{4:-}}" = "150" ]; then
            touch "$STATE_DIR/vpn_on"
          elif [ "${{3:-}}" = "700" ] && [ "${{4:-}}" = "150" ]; then
            rm -f "$STATE_DIR/vpn_on"
          fi
        fi
        ;;
      *)
        exit 0
        ;;
    esac
    ;;
  *)
    exit 0
    ;;
esac
"""

    def test_happy_path_passes(self):
        self.write_fake_adb(self.happy_adb_body())
        res = self.run_smoke()
        self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
        self.assertIn("smoke test passed", res.stdout)

    def test_disconnected_device_fails(self):
        self.write_fake_adb("""
echo "error: no devices/emulators found" >&2
exit 1
""")
        res = self.run_smoke()
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("smoke test passed", res.stdout)

    def test_stale_xml_does_not_mask_dump_failure(self):
        # Pre-populate a valid ui.xml before running smoke.sh.
        (self.out_dir / "ui.xml").write_text(SAMPLE_XML, encoding="utf-8")
        self.write_fake_adb(self.happy_adb_body(override_snippet="""
if [ "${1:-}" = "shell" ] && [ "${2:-}" = "uiautomator" ]; then
  echo "ERROR: could not get idle state." >&2
  exit 1
fi
"""))
        res = self.run_smoke()
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse((self.out_dir / "ui.xml").exists())

    def test_disconnected_during_no_crash_fails(self):
        self.write_fake_adb(self.happy_adb_body(override_snippet="""
if [ "${1:-}" = "logcat" ] && [ "${2:-}" = "-d" ] && [ "${3:-}" = "-b" ] && [ "${4:-}" = "crash" ]; then
  echo "error: device offline" >&2
  exit 1
fi
"""))
        res = self.run_smoke()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("adb logcat -d -b crash failed", res.stderr)

    def test_monkey_failure_or_disconnect_fails(self):
        self.write_fake_adb(self.happy_adb_body(override_snippet="""
if [ "${1:-}" = "shell" ] && [ "${2:-}" = "monkey" ]; then
  echo "error: device offline" >&2
  exit 1
fi
"""))
        res = self.run_smoke()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("monkey exited with status", res.stderr)

    def test_monkey_truncated_without_finished_marker_fails(self):
        self.write_fake_adb(self.happy_adb_body(override_snippet="""
if [ "${1:-}" = "shell" ] && [ "${2:-}" = "monkey" ]; then
  echo ":Monkey: seed=42 count=10"
  exit 0
fi
"""))
        res = self.run_smoke()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("monkey did not finish cleanly", res.stderr)

    def test_disconnected_during_disconnect_ip_check_fails(self):
        self.write_fake_adb(self.happy_adb_body(override_snippet="""
if [ "${1:-}" = "shell" ] && [ "${2:-}" = "ip" ] && [ ! -f "$STATE_DIR/vpn_on" ]; then
  echo "error: device offline" >&2
  exit 1
fi
"""))
        res = self.run_smoke()
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("smoke test passed", res.stdout)


if __name__ == "__main__":
    unittest.main()
