# SPDX-License-Identifier: MIT
"""End-to-end and ASAN+UBSAN tests for HUB-ID-01:
- Front LED 60 s alternating red/blue identify blink in kernel/w1700k_sdr/ledd.{h,c}
  (both LED_MODE=sdr and LED_MODE=tactical, preserving physical paperclip key priority,
  auto-expiry + stale/malformed file unlink, W1700K_LED_IDENTIFY_FILE override)
- Control Hub GET/POST /api/identify (default 60 s, 1..300 validation, 400 on invalid/out-of-range,
  stop=true early cancel, atomic tmpfs write, zero NAND touches)
- Runtime system.serial from W1700K_SERIAL_FILE (sanitized ASCII) + system.identify_remaining_s
  in GET /api/services, while GET /api/diag stays 100% redacted (ZERO serial leak)
- Hub SPA Identify button placed right next to #btn-diag, always-open dropdown with Serial & IP
  (1-item standalone + mesh.nodes ready), DOM-only Identify code, strictly relative ./api/identify,
  and node --check clean.
"""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
HUB_BUILD = ROOT / 'services/hub/build.py'
HUB_SPA = ROOT / 'services/hub/web/index.html'
CC = shutil.which(os.environ.get('CC', 'gcc')) or shutil.which('cc')

SYNTHETIC_SERIAL = 'W1700KTEST0001'


def _http_req(port: int, method: str, path: str, body: dict | str | None = None, timeout: float = 5.0):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    headers = {}
    payload = None
    if body is not None:
        headers['Content-Type'] = 'application/json'
        payload = body if isinstance(body, str) else json.dumps(body)
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    return resp.status, raw


class HubIdentifyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build_tmp = Path(tempfile.mkdtemp(prefix='w1700k-ident-bin-'))
        cls.addClassCleanup(shutil.rmtree, cls.build_tmp, True)

        subprocess.run([sys.executable, str(HUB_BUILD), 'host'], check=True, cwd=ROOT)

        cls.led_bin = cls.build_tmp / 'w1700k-led'
        if CC:
            subprocess.run(
                [
                    CC, '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror',
                    f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "include"}',
                    str(ROOT / 'kernel/w1700k_sdr/ledd.c'), '-lm', '-o', str(cls.led_bin),
                ],
                check=True,
            )

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-ident-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.procs: list[subprocess.Popen] = []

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

    def _spawn_hub(
        self,
        serial_file: Path,
        identify_file: Path,
        proc_mtd: Path | None = None,
        mtd_dir: Path | None = None,
        extra_args=(),
    ):
        port_file = self.tmp / f'hub-{len(self.procs)}.port'
        env = dict(
            os.environ,
            W1700K_SERIAL_FILE=str(serial_file),
            W1700K_LED_IDENTIFY_FILE=str(identify_file),
            W1700K_PROC_MTD=str(proc_mtd or (self.tmp / 'no-proc-mtd')),
            W1700K_MTD_DIR=str(mtd_dir or (self.tmp / 'no-mtd-dir')),
        )
        proc = subprocess.Popen(
            [
                str(HUB_BIN),
                '--listen', '127.0.0.1',
                '--port', '0',
                '--port-file', str(port_file),
                '--state', str(self.tmp / 'no-state.json'),
                '--ota-script', '/nonexistent/system-update',
                '--led-etc', str(self.tmp / 'no-led.conf'),
                '--led-run-mode', str(self.tmp / 'run-led/mode'),
                '--led-hints-dir', str(self.tmp / 'led-hints'),
                '--thermal-etc', str(self.tmp / 'no-thermal.conf'),
                '--thermal-run', str(self.tmp / 'run-thermal.conf'),
                *extra_args,
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.procs.append(proc)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if port_file.exists() and port_file.read_text().strip().isdigit():
                port = int(port_file.read_text().strip())
                if port > 0:
                    return port
            time.sleep(0.02)
        self.fail('w1700k-hubd did not bind port')

    @unittest.skipUnless(CC, 'needs a C compiler')
    def test_c_asan_ubsan_led_identify_harness(self):
        out = self.build_tmp / 'led_identify_check'
        subprocess.run(
            [
                CC, '-std=c11', '-Os', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                f'-I{ROOT / "kernel/w1700k_sdr"}',
                str(ROOT / 'tests/led_identify_check.c'),
                '-lm', '-o', str(out),
            ],
            check=True,
        )
        res = subprocess.run([str(out)], capture_output=True, text=True, check=True, timeout=15)
        self.assertIn('ALL TESTS PASSED', res.stdout)

    @unittest.skipUnless(CC, 'needs a C compiler')
    def test_w1700k_led_status_reads_identify_env_and_unlinks_stale(self):
        ident_file = self.tmp / 'identify'
        mode_conf = self.tmp / 'led.conf'
        mode_run = self.tmp / 'run-led/mode'
        hints_dir = self.tmp / 'led-hints'
        hints_dir.mkdir()
        mode_conf.write_text('LED_MODE=sdr\n')

        def run_status() -> dict:
            env = dict(os.environ, W1700K_LED_IDENTIFY_FILE=str(ident_file))
            res = subprocess.run(
                [
                    str(self.led_bin), '-', '--status',
                    '--state', str(self.tmp / 'no-state.json'),
                    '--done', str(self.tmp / 'no-done'),
                    '--key', str(self.tmp / 'no-key'),
                    '--mode-conf', str(mode_conf),
                    '--mode-run', str(mode_run),
                    '--hints-dir', str(hints_dir),
                    '--hint-file', str(self.tmp / 'no-hint'),
                ],
                env=env, capture_output=True, text=True, check=True, timeout=5,
            )
            return json.loads(res.stdout)

        # Absent file -> inactive
        st = run_status()
        self.assertEqual(st['identify_active'], 0)
        self.assertEqual(st['identify_remaining_s'], 0)

        # Active monotonic ms deadline -> active in both sdr and tactical modes
        until_ms = int(time.monotonic() * 1000) + 60_000
        ident_file.write_text(f'{until_ms}\n')
        st = run_status()
        self.assertEqual(st['mode'], 'sdr')
        self.assertEqual(st['identify_active'], 1)
        self.assertGreaterEqual(st['identify_remaining_s'], 55)
        self.assertLessEqual(st['identify_remaining_s'], 60)

        mode_run.parent.mkdir(parents=True, exist_ok=True)
        mode_run.write_text('tactical\n')
        st = run_status()
        self.assertEqual(st['mode'], 'tactical')
        self.assertEqual(st['identify_active'], 1)
        self.assertGreaterEqual(st['identify_remaining_s'], 55)

        # Expired deadline -> inactive and stale file unlinked
        ident_file.write_text('1\n')
        st = run_status()
        self.assertEqual(st['identify_active'], 0)
        self.assertEqual(st['identify_remaining_s'], 0)
        self.assertFalse(ident_file.exists(), 'expired identify file must be unlinked')

        # Malformed file -> inactive and unlinked
        ident_file.write_text('not-a-timestamp\n')
        st = run_status()
        self.assertEqual(st['identify_active'], 0)
        self.assertFalse(ident_file.exists(), 'malformed identify file must be unlinked')

    def test_hub_identify_api_serial_and_diag_redaction(self):
        serial_file = self.tmp / 'w1700k,serial'
        ident_file = self.tmp / 'run-led/identify'
        # Device-tree string property is typically NUL-terminated
        serial_file.write_bytes(SYNTHETIC_SERIAL.encode('ascii') + b'\x00')

        port = self._spawn_hub(serial_file, ident_file)

        # 1. Initial GET /api/identify -> inactive
        code, raw = _http_req(port, 'GET', '/api/identify')
        self.assertEqual(code, 200, raw)
        d = json.loads(raw.decode())
        self.assertTrue(d['ok'])
        self.assertFalse(d['active'])
        self.assertEqual(d['remaining_s'], 0)

        # 2. GET /api/services exposes runtime system.serial and identify_remaining_s == 0
        code, raw = _http_req(port, 'GET', '/api/services')
        self.assertEqual(code, 200)
        svcs = json.loads(raw.decode())
        self.assertEqual(svcs['system']['serial'], SYNTHETIC_SERIAL)
        self.assertEqual(svcs['system']['identify_remaining_s'], 0)

        # 3. GET /api/diag (JSON + TXT) MUST remain 100% redacted (ZERO serial leak!)
        for path in ('/api/diag', '/api/diag?format=txt'):
            code, d_raw = _http_req(port, 'GET', path)
            self.assertEqual(code, 200)
            self.assertNotIn(SYNTHETIC_SERIAL, d_raw.decode('utf-8', errors='replace'),
                             f'{path} must NEVER leak device serial')

        # 4. POST /api/identify with empty object {} -> defaults to 60 s and writes atomic monotonic ms file
        t_before_ms = int(time.monotonic() * 1000)
        code, raw = _http_req(port, 'POST', '/api/identify', {})
        self.assertEqual(code, 200, raw)
        d = json.loads(raw.decode())
        self.assertTrue(d['ok'])
        self.assertTrue(d['active'])
        self.assertEqual(d['remaining_s'], 60)
        self.assertTrue(ident_file.is_file())
        written_ms = int(ident_file.read_text().strip())
        self.assertGreaterEqual(written_ms, t_before_ms + 59_000)
        self.assertLessEqual(written_ms, t_before_ms + 62_000)

        # 5. GET /api/identify & GET /api/services reflect active countdown
        code, raw = _http_req(port, 'GET', '/api/identify')
        self.assertEqual(code, 200)
        d = json.loads(raw.decode())
        self.assertTrue(d['active'])
        self.assertGreaterEqual(d['remaining_s'], 55)
        self.assertLessEqual(d['remaining_s'], 60)

        code, raw = _http_req(port, 'GET', '/api/services')
        self.assertEqual(code, 200)
        svcs = json.loads(raw.decode())
        self.assertGreaterEqual(svcs['system']['identify_remaining_s'], 55)
        self.assertLessEqual(svcs['system']['identify_remaining_s'], 60)

        # 6. Explicit custom duration within 1..300
        code, raw = _http_req(port, 'POST', '/api/identify', {'duration_s': 120})
        self.assertEqual(code, 200, raw)
        d = json.loads(raw.decode())
        self.assertTrue(d['active'])
        self.assertEqual(d['remaining_s'], 120)

        # 7. Invalid / out-of-range payloads -> HTTP 400 (must not clobber active file)
        for bad in (
            {'duration_s': 0},
            {'duration_s': -10},
            {'duration_s': 301},
            {'duration_s': 999999},
            {'duration_s': '60'},
            {'duration_s': 12.5},
            {'duration_s': None},
            {'stop': 'true'},
            {'stop': 1},
            {'stop': True, 'duration_s': 60},
            {'unknown_key': 1},
            {'duration_s': 60, 'extra': 1},
            'not-json',
            '[]',
        ):
            code, raw = _http_req(port, 'POST', '/api/identify', bad)
            self.assertEqual(code, 400, f'expected 400 for {bad!r}, got {code}: {raw}')

        # Still active after rejected requests
        code, raw = _http_req(port, 'GET', '/api/identify')
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw.decode())['active'])

        # 8. Early stop via {"stop": true} -> unlinks file, returns active: false, remaining_s: 0
        code, raw = _http_req(port, 'POST', '/api/identify', {'stop': True})
        self.assertEqual(code, 200, raw)
        d = json.loads(raw.decode())
        self.assertTrue(d['ok'])
        self.assertFalse(d['active'])
        self.assertEqual(d['remaining_s'], 0)
        self.assertFalse(ident_file.exists())

        code, raw = _http_req(port, 'GET', '/api/services')
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw.decode())['system']['identify_remaining_s'], 0)

        # 9. Unsupported method -> 405
        code, _ = _http_req(port, 'DELETE', '/api/identify')
        self.assertEqual(code, 405)

        # 10. Absent serial file & absent /proc/mtd on a fresh hubd -> system.serial is null
        port_none = self._spawn_hub(self.tmp / 'no-serial', self.tmp / 'run-led2/identify')
        code, raw = _http_req(port_none, 'GET', '/api/services')
        self.assertEqual(code, 200)
        self.assertIsNone(json.loads(raw.decode())['system']['serial'])

    def test_calibration_mtd_readonly_serial_fallback_and_diag_redaction(self):
        """When /proc/device-tree/chosen/w1700k,serial is absent (real W1700K hardware),
        w1700k-hubd scans /proc/mtd for "calibration", opens /dev/mtdXro strictly O_RDONLY,
        extracts serial_number= from the 0x800-byte window, caches it once at startup,
        never leaks adjacent calibration credentials, and keeps /api/diag 100% redacted."""
        mtd_serial = 'W1700KTEST000001'
        proc_mtd = self.tmp / 'proc_mtd'
        mtd_dir = self.tmp / 'dev_mtd'
        mtd_dir.mkdir()
        proc_mtd.write_text(
            'dev:    size   erasesize  name\n'
            'mtd0: 00080000 00040000 "bl2"\n'
            'mtd1: 00380000 00040000 "fip"\n'
            'mtd2: 00200000 00040000 "calibration"\n'
            'mtd3: 07900000 00040000 "ubi"\n',
            encoding='utf-8',
        )
        mtd2ro = mtd_dir / 'mtd2ro'
        payload = (
            b'wifi_psk=DO_NOT_LEAK_PSK\n'
            + f'serial_number={mtd_serial}\x00\n'.encode('ascii')
            + b'password=SECRET_CAL_PASS\r\n'
        )
        payload += b'\xff' * (2048 - len(payload))
        mtd2ro.write_bytes(payload)
        mtd2ro.chmod(0o444)  # read-only: any accidental O_RDWR open fails

        port = self._spawn_hub(
            serial_file=self.tmp / 'absent-dt-serial',
            identify_file=self.tmp / 'run-led-mtd/identify',
            proc_mtd=proc_mtd,
            mtd_dir=mtd_dir,
        )

        # 1. GET /api/services returns the calibration serial and zero adjacent secrets
        code, raw = _http_req(port, 'GET', '/api/services')
        self.assertEqual(code, 200)
        text = raw.decode('utf-8')
        svcs = json.loads(text)
        self.assertEqual(svcs['system']['serial'], mtd_serial)
        self.assertNotIn('DO_NOT_LEAK_PSK', text)
        self.assertNotIn('SECRET_CAL_PASS', text)

        # 2. Cached once at startup: unlinking mtd2ro does not break subsequent polls (no repeat MTD reads)
        mtd2ro.chmod(0o644)
        mtd2ro.unlink()
        code, raw2 = _http_req(port, 'GET', '/api/services')
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw2.decode())['system']['serial'], mtd_serial)

        # 3. GET /api/diag (JSON + TXT) remains 100% redacted (ZERO serial or secret leak)
        for path in ('/api/diag', '/api/diag?format=txt'):
            code, d_raw = _http_req(port, 'GET', path)
            self.assertEqual(code, 200)
            d_txt = d_raw.decode('utf-8', errors='replace')
            self.assertNotIn(mtd_serial, d_txt, f'{path} must NEVER leak calibration serial')
            self.assertNotIn('DO_NOT_LEAK_PSK', d_txt)
            self.assertNotIn('SECRET_CAL_PASS', d_txt)

        # 4. /proc/mtd without "calibration" partition -> system.serial is null
        proc_mtd_no_cal = self.tmp / 'proc_mtd_nocal'
        proc_mtd_no_cal.write_text('dev:    size   erasesize  name\nmtd0: 00080000 00040000 "bl2"\n')
        port2 = self._spawn_hub(
            serial_file=self.tmp / 'absent-dt-serial-2',
            identify_file=self.tmp / 'run-led-mtd2/identify',
            proc_mtd=proc_mtd_no_cal,
            mtd_dir=mtd_dir,
        )
        code, raw3 = _http_req(port2, 'GET', '/api/services')
        self.assertEqual(code, 200)
        self.assertIsNone(json.loads(raw3.decode())['system']['serial'])

    def test_hub_spa_identify_button_dropdown_and_node_check(self):
        html = HUB_SPA.read_text(encoding='utf-8')

        # 1. Identify button sits right next to #btn-diag in the header
        diag_idx = html.find('id="btn-diag"')
        ident_idx = html.find('id="btn-identify"')
        refresh_idx = html.find('id="btn-refresh"')
        self.assertGreater(diag_idx, 0)
        self.assertGreater(ident_idx, diag_idx, '#btn-identify must appear right after #btn-diag')
        self.assertLess(ident_idx, refresh_idx, '#btn-identify must appear before #btn-refresh')
        self.assertIn('id="identify-menu"', html)
        self.assertIn('./api/identify', html)
        self.assertIn('mesh.nodes', html)

        # 2. Extract Identify JS block and verify DOM-only (zero innerHTML/outerHTML/document.write/CDNs)
        js = re.search(r'<script>(.*)</script>', html, re.S).group(1)
        id_start = js.find('const identifyState')
        id_end = js.find("$('btn-diag').addEventListener", id_start)
        self.assertGreater(id_start, 0)
        self.assertGreater(id_end, id_start)
        id_js = js[id_start:id_end]
        for forbidden in ('innerHTML', 'outerHTML', 'document.write', 'http://', 'https://'):
            self.assertNotIn(forbidden, id_js, f'Identify JS must not use {forbidden!r}')
        self.assertIn('./api/identify', id_js)

        # 3. Full Hub JS syntax check via node --check
        subprocess.run(['node', '--check'], input=js, text=True, check=True)

        # 4. Run getIdentifyDevices() logic under Node for standalone (1 device) & mesh (multi-device)
        harness = (
            'function ncHost() { return "10.77.0.1"; }\n'
            'const identifyState = {open: false, busy: false, remainingS: 0, deadlineMs: 0, lastData: null};\n'
            + js[js.find('function identifyRemainingNow()'):js.find('function renderIdentifyButton()')]
            + '\n'
            'const standalone = getIdentifyDevices({listen: "10.77.0.1:80", system: {serial: "W1700KTEST0001", interfaces: [{name: "eth1", ipv4: "10.77.0.1", internal: false}]}});\n'
            'const mesh = getIdentifyDevices({listen: "10.77.0.1:80", system: {serial: "W1700KTEST0001"}, mesh: {nodes: [{id: "n1", serial: "W1700KTEST0001", ip: "10.77.0.1", is_self: true}, {id: "n2", serial: "W1700KTEST0002", ip: "10.77.0.2", is_self: false}]}});\n'
            'console.log(JSON.stringify({standalone, mesh}));\n'
        )
        res = subprocess.run(['node', '-e', harness], capture_output=True, text=True, check=True, timeout=5)
        out = json.loads(res.stdout)
        self.assertEqual(len(out['standalone']), 1)
        self.assertEqual(out['standalone'][0]['serial'], 'W1700KTEST0001')
        self.assertEqual(out['standalone'][0]['ip'], '10.77.0.1')
        self.assertTrue(out['standalone'][0]['isSelf'])
        self.assertEqual(len(out['mesh']), 2)
        self.assertEqual(out['mesh'][1]['serial'], 'W1700KTEST0002')
        self.assertEqual(out['mesh'][1]['ip'], '10.77.0.2')


if __name__ == '__main__':
    unittest.main()
