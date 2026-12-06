# SPDX-License-Identifier: MIT
"""BUG-NAND-BOOT-01 regression tests: enforce ZERO NAND writes / /durable attaches at boot.

1. Static audit of rcS, inittab, boot-enabled w1700k-* scripts, system-update status-ro,
   and w1700k-hubd's ota_probe_tick() asserting ZERO boot-path calls to durable-run,
   durable-open, ubiattach, w1700k-overrides restore, or `system-update status`.
2. Dynamic canary tests injecting a failing/logging durable-run shim while running:
   - `system-update status-ro` across clean, root-pending, loader-pending, RAM, and confirmed states
   - `w1700k-hub run` startup
   - live compiled `w1700k-hubd` startup + repeated poll ticks + `POST /api/ota/confirm`
     (including external-confirm `"nothing is staged"` recovery)
   asserting 0 durable-run invocations on every boot/poll path.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / 'platform/rootfs/overlay'
RCS = OVERLAY / 'etc/init.d/rcS'
INITTAB = OVERLAY / 'etc/inittab'
SYSTEM_UPDATE = OVERLAY / 'usr/sbin/system-update'
HUB_SCRIPT = OVERLAY / 'usr/sbin/w1700k-hub'
HUB_SRC = ROOT / 'services/hub/src/main.c'
HUB_BUILD = ROOT / 'services/hub/build.py'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'

OLD_ROOT = b'hsqs old rootfs image for zero-nand boot test'
NEW_ROOT = b'hsqs new rootfs image for zero-nand boot test'
LOADER_IMG = b'\xd0\x0d\xfe\xed' + b'W1700K SDR second ARM loader' + bytes(range(128)) * 4


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _strip_shell_comments(text: str) -> str:
    out = []
    for line in text.splitlines():
        s = line.lstrip()
        if s.startswith('#'):
            continue
        out.append(line)
    return '\n'.join(out)


def _extract_case_branch(text: str, label: str) -> str:
    """Extract a top-level shell `case` branch `<label>) ... ;;`."""
    m = re.search(rf'(?m)^{re.escape(label)}\)\n(.*?)^\s*;;\s*$', text, re.S)
    if not m:
        raise AssertionError(f'case branch {label}) not found')
    return m.group(1)


class TestStaticZeroNandBootAudit(unittest.TestCase):
    FORBIDDEN_BOOT_PATTERNS = (
        r'\bdurable-run\b',
        r'\bdurable-open\b',
        r'\bubiattach\b',
        r'\bubimkvol\b',
        r'\bubiformat\b',
        r'\bfw_setenv\b',
        r'\bw1700k-overrides\b',
        r'\bsystem-update\s+status\b',
    )

    def test_rcs_has_zero_durable_or_nand_calls(self):
        code = _strip_shell_comments(RCS.read_text())
        for pat in self.FORBIDDEN_BOOT_PATTERNS:
            self.assertIsNone(re.search(pat, code), f'rcS must not match {pat!r}')

    def test_inittab_boot_scripts_have_zero_durable_or_nand_calls(self):
        boot_scripts = []
        for raw in INITTAB.read_text().splitlines():
            line = raw.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split(':', 3)
            if len(parts) < 4:
                continue
            action, cmd = parts[2], parts[3].strip()
            if action not in ('sysinit', 'respawn'):
                continue
            exe = cmd.split()[0]
            if exe.startswith(('/usr/sbin/', '/etc/init.d/')):
                rel = exe.lstrip('/')
                boot_scripts.append((rel, cmd))

        self.assertGreater(len(boot_scripts), 5)

        # Also include rcS helpers that run unconditionally at boot.
        for extra in ('usr/sbin/w1700k-network', 'usr/sbin/w1700k-logcap', 'usr/sbin/verify-storage'):
            boot_scripts.append((extra, f'/{extra}'))

        for rel, cmd in boot_scripts:
            path = OVERLAY / rel
            self.assertTrue(path.is_file(), f'missing overlay script {rel} (from {cmd})')
            code = _strip_shell_comments(path.read_text())
            if rel == 'usr/sbin/w1700k-keyslot':
                # w1700k-keyslot only opens /durable on explicit operator/button commands
                # (program/toggle/purge); its boot) and serve) branches must never touch durable.
                for branch in ('boot', 'serve'):
                    body = _extract_case_branch(code, branch)
                    for pat in self.FORBIDDEN_BOOT_PATTERNS + (r'\bin_durable\b', r'\$DURABLE_RUN'):
                        self.assertIsNone(re.search(pat, body),
                                          f'w1700k-keyslot {branch}) must not match {pat!r}')
                continue

            for pat in self.FORBIDDEN_BOOT_PATTERNS:
                self.assertIsNone(re.search(pat, code),
                                  f'boot script {rel} must not match {pat!r}')

    def test_system_update_status_ro_is_strictly_read_only(self):
        body = _strip_shell_comments(_extract_case_branch(SYSTEM_UPDATE.read_text(), 'status-ro'))
        for forbidden in ('durable-run', 'durable-open', 'ubiattach', '/durable', 'request', 'forget'):
            self.assertNotIn(forbidden, body, f'system-update status-ro must not reference {forbidden!r}')
        self.assertIn('ota_pending=', body)
        self.assertIn('CONFIRMED_MARKER', body)

    def test_hubd_ota_probe_uses_status_ro_never_status(self):
        src = HUB_SRC.read_text()
        m = re.search(r'static void ota_probe_tick\(.*?\n\}', src, re.S)
        self.assertIsNotNone(m, 'ota_probe_tick() not found in services/hub/src/main.c')
        fn = m.group(0)
        self.assertIn('"status-ro"', fn)
        self.assertNotIn('"status"', fn)


class TestDynamicZeroNandCanary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not HUB_BIN.is_file():
            res = subprocess.run(
                ['python3', str(HUB_BUILD), 'host'],
                capture_output=True, text=True,
            )
            if res.returncode != 0:
                raise RuntimeError(f'failed to build w1700k-hubd:\n{res.stdout}\n{res.stderr}')
        cls.hubd = HUB_BIN

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-zero-nand-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=2)
            if p.stdout is not None:
                p.stdout.close()
            if p.stderr is not None:
                p.stderr.close()

    def _make_system_update_harness(self, name='su'):
        """Create a patched copy of the real system-update with a controllable durable-run canary."""
        d = self.tmp / name
        for sub in ('durable', 'dev', 'notes', 'sys/mtd/mtd5', 'sys/ubi/ubi0_1', 'work', 'bin'):
            (d / sub).mkdir(parents=True)
        (d / 'dev/ubi0_1').write_bytes(OLD_ROOT)
        (d / 'sys/mtd/mtd5/size').write_text('786432\n')
        (d / 'sys/ubi/ubi0_1/reserved_ebs').write_text('30\n')
        (d / 'sys/ubi/ubi0_1/usable_eb_size').write_text('126976\n')
        (d / 'installed').write_text('1\n')
        (d / 'durable_mode').write_text('fail\n')
        (d / 'durable_calls').write_text('')

        overrides = (
            f'installed() {{ [ "$(cat "{d}/installed" 2>/dev/null)" = "1" ]; }}\n'
            'loader_applies() { :; }\n'
            'loader_starts_second() { :; }\n'
            f'partition() {{ echo "{d}/dev/mtd5ro"; }}\n'
            f'volume() {{ echo "{d}/dev/ubi0_1"; }}\n'
            f'loader_note() {{ cat "{d}/notes/$1" 2>/dev/null || :; }}\n'
            f'second_loader() {{ cat "{d}/second" 2>/dev/null || :; }}\n'
        )
        text = SYSTEM_UPDATE.read_text()
        for old, new in (
            ('. /etc/w1700k/storage.conf\n', ''),
            ('/usr/sbin/durable-run', str(d / 'durable-run')),
            ('STAGED=/durable/update', f'STAGED={d}/durable/update'),
            ('df -k /durable', f'df -k {d}/durable'),
            ('/sys/class/mtd', f'{d}/sys/mtd'),
            ('/sys/class/ubi', f'{d}/sys/ubi'),
            ('\t\tsleep 1\n', '\t\tsleep 0\n'),
            ('case ${1:-} in\nstatus)', overrides + 'case ${1:-} in\nstatus)'),
        ):
            self.assertIn(old, text)
            text = text.replace(old, new)

        su_script = d / 'system-update'
        su_script.write_text(text)
        su_script.chmod(0o755)

        durable_run = d / 'durable-run'
        durable_run.write_text(
            '#!/bin/sh\n'
            f'echo "CALLED: $*" >> "{d}/durable_calls"\n'
            f'mode=$(cat "{d}/durable_mode" 2>/dev/null || echo fail)\n'
            'if [ "$mode" != "allow" ]; then\n'
            '  echo "CANARY: durable-run invoked during zero-NAND boot/poll!" >&2\n'
            '  exit 99\n'
            'fi\n'
            'exec "$@"\n'
        )
        durable_run.chmod(0o755)

        sync_bin = d / 'bin/sync'
        sync_bin.write_text('#!/bin/sh\nexit 0\n')
        sync_bin.chmod(0o755)

        confirmed_marker = d / 'ota-confirmed'

        # Thin wrapper setting W1700K_OTA_CONFIRMED + PATH so hubd can exec it directly.
        su_exec = d / 'system-update-exec'
        su_exec.write_text(
            '#!/bin/sh\n'
            f'export PATH="{d}/bin:$PATH"\n'
            f'export W1700K_OTA_CONFIRMED="{confirmed_marker}"\n'
            f'exec sh "{su_script}" "$@"\n'
        )
        su_exec.chmod(0o755)
        return d, su_exec, confirmed_marker

    def _durable_calls(self, d: Path) -> list[str]:
        raw = (d / 'durable_calls').read_text().splitlines()
        return [line for line in raw if line.strip()]

    def _parse_kv(self, stdout: str) -> dict[str, str]:
        return dict(line.split('=', 1) for line in stdout.splitlines() if '=' in line)

    def test_system_update_status_ro_canary_all_states(self):
        d, su, marker = self._make_system_update_harness('su-states')

        def run_su(*args):
            return subprocess.run([str(su), *args], capture_output=True, text=True)

        # 1. Clean boot -> ota_pending=0, zero durable-run calls
        r = run_su('status-ro')
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = self._parse_kv(r.stdout)
        self.assertEqual(kv['running'], _sha256(OLD_ROOT))
        self.assertEqual(kv['ota_pending'], '0')
        self.assertEqual(kv['confirmed'], '0')
        self.assertEqual(self._durable_calls(d), [])

        # 2. update_tried != running -> ota_pending=0, zero durable-run calls
        (d / 'notes/update_tried').write_text(_sha256(NEW_ROOT))
        r = run_su('status-ro')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._parse_kv(r.stdout)['ota_pending'], '0')
        self.assertEqual(self._durable_calls(d), [])

        # 3. update_tried == running (unconfirmed OTA booted) -> ota_pending=1, zero durable-run calls
        (d / 'dev/ubi0_1').write_bytes(NEW_ROOT)
        r = run_su('status-ro')
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = self._parse_kv(r.stdout)
        self.assertEqual(kv['running'], _sha256(NEW_ROOT))
        self.assertEqual(kv['tried'], _sha256(NEW_ROOT))
        self.assertEqual(kv['ota_pending'], '1')
        self.assertEqual(kv['confirmed'], '0')
        self.assertEqual(self._durable_calls(d), [])

        # 4. RAM recovery boot -> ota_pending=0 even if update_tried matches ubi0_1
        (d / 'installed').write_text('0\n')
        r = run_su('status-ro')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._parse_kv(r.stdout)['ota_pending'], '0')
        self.assertEqual(self._durable_calls(d), [])
        (d / 'installed').write_text('1\n')

        # 5. Confirmed marker present -> ota_pending=0, confirmed=1, zero durable-run calls
        marker.touch()
        r = run_su('status-ro')
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = self._parse_kv(r.stdout)
        self.assertEqual(kv['ota_pending'], '0')
        self.assertEqual(kv['confirmed'], '1')
        self.assertEqual(self._durable_calls(d), [])
        marker.unlink()

        # 6. Loader pending: loader_tried == loader_booted == second_loader -> ota_pending=1
        (d / 'notes/update_tried').unlink()
        (d / 'notes/loader_tried').write_text(_sha256(LOADER_IMG))
        (d / 'second').write_text(_sha256(LOADER_IMG))
        r = run_su('status-ro')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._parse_kv(r.stdout)['ota_pending'], '0', 'loader not booted yet')

        (d / 'notes/loader_booted').write_text(_sha256(LOADER_IMG))
        r = run_su('status-ro')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self._parse_kv(r.stdout)['ota_pending'], '1')
        self.assertEqual(self._durable_calls(d), [])

        # 7. Explicit stage + reboot + confirm creates marker; subsequent status-ro uses 0 durable-run calls
        (d / 'notes/loader_tried').unlink()
        (d / 'notes/loader_booted').unlink()
        (d / 'second').unlink()
        (d / 'dev/ubi0_1').write_bytes(OLD_ROOT)
        img = d / 'work/new.squashfs'
        img.write_bytes(NEW_ROOT)
        (d / 'durable_mode').write_text('allow\n')
        self.assertEqual(run_su('stage', str(img), _sha256(NEW_ROOT)).returncode, 0)
        (d / 'dev/ubi0_1').write_bytes(NEW_ROOT)
        (d / 'notes/update_tried').write_text(_sha256(NEW_ROOT))
        # Confirm touches marker
        r_conf = run_su('confirm')
        self.assertEqual(r_conf.returncode, 0, r_conf.stderr)
        self.assertTrue(marker.exists(), 'system-update confirm must create confirmed marker')

        # Re-arm failing canary & reset counter
        (d / 'durable_calls').write_text('')
        (d / 'durable_mode').write_text('fail\n')
        r = run_su('status-ro')
        self.assertEqual(r.returncode, 0, r.stderr)
        kv = self._parse_kv(r.stdout)
        self.assertEqual(kv['ota_pending'], '0')
        self.assertEqual(kv['confirmed'], '1')
        self.assertEqual(self._durable_calls(d), [])

    def test_w1700k_hub_script_startup_never_calls_overrides_or_durable(self):
        fake_bin = self.tmp / 'hub-startup-bin'
        fake_bin.mkdir()
        hubd_log = self.tmp / 'hubd-started.log'
        canary_log = self.tmp / 'hub-canary.log'
        canary_log.write_text('')

        fake_hubd = fake_bin / 'w1700k-hubd'
        fake_hubd.write_text(f'#!/bin/sh\necho "$*" > "{hubd_log}"\nexit 0\n')
        fake_hubd.chmod(0o755)

        for name in ('w1700k-overrides', 'durable-run', 'durable-open', 'ubiattach'):
            p = fake_bin / name
            p.write_text(f'#!/bin/sh\necho "{name} $*" >> "{canary_log}"\nexit 99\n')
            p.chmod(0o755)

        conf = self.tmp / 'hub.conf'
        conf.write_text('HUB_ENABLE=1\nHUB_PORT=8080\nHUB_LISTEN=127.0.0.1\n')
        run_dir = self.tmp / 'hub-run'

        env = dict(
            os.environ,
            PATH=f'{fake_bin}:{os.environ["PATH"]}',
            W1700K_HUB_CONF=str(conf),
            W1700K_HUB_RUN=str(run_dir),
            W1700K_LOGCAP='/nonexistent/logcap',
            W1700K_TX='/nonexistent/tx',
        )
        res = subprocess.run(['sh', str(HUB_SCRIPT), 'run'], capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(hubd_log.exists(), 'w1700k-hub run did not launch w1700k-hubd')
        self.assertEqual(canary_log.read_text().strip(), '',
                         'w1700k-hub run must never invoke w1700k-overrides or durable-run')

    def _spawn_hub(self, su_exec: Path, marker: Path, extra_args=()):
        port_file = self.tmp / f'hub-port-{len(self.procs)}'
        args = [
            str(self.hubd),
            '--listen', '127.0.0.1',
            '--port', '0',
            '--port-file', str(port_file),
            '--state', str(self.tmp / 'no-state.json'),
            '--ota-script', str(su_exec),
            '--ota-confirmed-file', str(marker),
            '--durable-lock', str(self.tmp / 'no-durable-lock'),
            '--ota-poll-ms', '150',
            *extra_args,
        ]
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.procs.append(proc)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if port_file.exists() and port_file.read_text().strip():
                port = int(port_file.read_text().strip())
                break
            if proc.poll() is not None:
                raise RuntimeError(f'hubd exited early: {proc.stderr.read().decode()}')
            time.sleep(0.02)
        else:
            raise TimeoutError('hubd did not publish port')

        def req(method, path, body=None):
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            headers = {'Content-Type': 'application/json'} if body is not None else {}
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            conn.close()
            return resp.status, data

        return req

    def test_hubd_startup_poll_and_confirm_zero_nand_canary(self):
        d, su_exec, marker = self._make_system_update_harness('su-hubd')

        # Pre-stage a real OTA update in fake durable (explicit setup), then re-arm failing canary.
        img = d / 'work/new.squashfs'
        img.write_bytes(NEW_ROOT)
        (d / 'durable_mode').write_text('allow\n')
        st = subprocess.run([str(su_exec), 'stage', str(img), _sha256(NEW_ROOT)],
                            capture_output=True, text=True)
        self.assertEqual(st.returncode, 0, st.stderr)
        (d / 'durable_calls').write_text('')
        (d / 'durable_mode').write_text('fail\n')

        # 1. Start hubd while old root is still running (update_tried empty) -> multiple polls, 0 durable calls
        req = self._spawn_hub(su_exec, marker)
        time.sleep(0.55)  # covers startup + >= 3 poll ticks at 150ms
        code, raw = req('GET', '/api/services')
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(raw)['system']['ota_pending'])
        self.assertEqual(self._durable_calls(d), [],
                         'hubd startup/idle polling must make ZERO durable-run calls')

        # 2. Simulate reboot into staged root (update_tried == running), canary STILL failing!
        (d / 'dev/ubi0_1').write_bytes(NEW_ROOT)
        (d / 'notes/update_tried').write_text(_sha256(NEW_ROOT))
        deadline = time.monotonic() + 3.0
        pending = False
        while time.monotonic() < deadline:
            code, raw = req('GET', '/api/services')
            self.assertEqual(code, 200)
            if json.loads(raw)['system']['ota_pending']:
                pending = True
                break
            time.sleep(0.05)
        self.assertTrue(pending, 'hubd failed to detect unconfirmed OTA via read-only status-ro')
        self.assertEqual(self._durable_calls(d), [],
                         'detecting ota_pending must make ZERO durable-run calls')

        # 3. Explicit operator click POST /api/ota/confirm -> opens durable once, creates marker, clears banner
        (d / 'durable_mode').write_text('allow\n')
        code, raw = req('POST', '/api/ota/confirm')
        self.assertEqual(code, 200, raw)
        resp = json.loads(raw)
        self.assertTrue(resp['ok'])
        self.assertIn('settled on root', resp['output'])
        self.assertTrue(marker.exists())
        self.assertGreater(len(self._durable_calls(d)), 0, 'explicit confirm should touch durable')

        # 4. Re-arm failing canary -> subsequent polls stay ota_pending=False with ZERO durable-run calls
        (d / 'durable_calls').write_text('')
        (d / 'durable_mode').write_text('fail\n')
        time.sleep(0.55)
        code, raw = req('GET', '/api/services')
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(raw)['system']['ota_pending'])
        self.assertEqual(self._durable_calls(d), [],
                         'post-confirm hubd polling must make ZERO durable-run calls')

    def test_hubd_confirm_handles_nothing_is_staged_idempotently(self):
        """If OTA was already confirmed externally without touching marker, POST /api/ota/confirm
        sees `nothing is staged`, clears ota_pending=0, creates marker, and returns HTTP 200."""
        d, su_exec, marker = self._make_system_update_harness('su-ext-confirm')
        (d / 'dev/ubi0_1').write_bytes(NEW_ROOT)
        (d / 'notes/update_tried').write_text(_sha256(NEW_ROOT))
        # No /durable/update/request exists, and marker does not exist yet.
        req = self._spawn_hub(su_exec, marker)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            _, raw = req('GET', '/api/services')
            if json.loads(raw)['system']['ota_pending']:
                break
            time.sleep(0.05)
        self.assertTrue(json.loads(raw)['system']['ota_pending'])
        self.assertEqual(self._durable_calls(d), [])

        # Allow explicit confirm to run; system-update confirm reports "nothing is staged" (exit 1)
        (d / 'durable_mode').write_text('allow\n')
        code, raw = req('POST', '/api/ota/confirm')
        self.assertEqual(code, 200, raw)
        resp = json.loads(raw)
        self.assertTrue(resp['ok'])
        self.assertIn('nothing is staged', resp['output'])
        self.assertTrue(marker.exists(), 'hubd must touch ota-confirmed on nothing-is-staged')

        # Banner is immediately cleared and subsequent polls make 0 durable calls
        (d / 'durable_calls').write_text('')
        (d / 'durable_mode').write_text('fail\n')
        time.sleep(0.4)
        _, raw = req('GET', '/api/services')
        self.assertFalse(json.loads(raw)['system']['ota_pending'])
        self.assertEqual(self._durable_calls(d), [])

        # Repeat confirm returns 409 Conflict without touching durable
        code2, _ = req('POST', '/api/ota/confirm')
        self.assertEqual(code2, 409)
        self.assertEqual(self._durable_calls(d), [])


if __name__ == '__main__':
    unittest.main()
