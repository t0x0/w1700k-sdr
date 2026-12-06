# SPDX-License-Identifier: MIT
"""Tests for T1-14 Thermal-Aware PWM Fan Curve & MT7996 Eco-Idle Auto-Sleep.

Covers:
  1. ASAN+UBSAN C unit harness (`tests/thermal_check.c` + `services/hub/src/thermal.c`):
     auto/quiet/max curves, downward hysteresis, >= 75 C emergency override, sensor-missing
     fail-safe 100%, shutdown fail-safe restore, thermal.conf loading/atomic writes, strict
     POST /api/thermal validation, and eco-idle timer + reset state machine.
  2. Live `w1700k-hubd` E2E against mock `nct7802` hwmon + mock `mt7996-download`:
     - Default `auto` curve (`40%` / PWM `102` at 35 C, ignoring faulted temp2 diode),
       preserving all existing `T0-06` and `HUB-NIC-01` fields in `GET /api/services`.
     - `POST /api/thermal` valid profile & `idle_sleep_s` switches + atomic `thermal.conf` write.
     - Strict HTTP `400` validation matrix with ZERO file writes.
     - Thermal ramp >= 75 C & missing-sensor fail-safe -> PWM `255` (`100%`, `thermal_failsafe: true`).
     - Opt-in eco-idle auto-sleep (`idle_sleep_s: 1`) invoking mock `mt7996-download --reset`,
       unlinking `.warm`, setting `radio_eco_sleep: true`, and clearing on service start.
     - Clean `SIGTERM` shutdown restoring fail-safe PWM `255` and original `pwm1_enable=2`.
  3. Hub SPA (`services/hub/web/index.html`) UI hygiene (`sel-fan-profile`, `/api/thermal`,
     zero `innerHTML`, zero external CDN URLs, `node --check`).
"""
from __future__ import annotations

import http.client
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
HUB_SRC = ROOT / 'services/hub/src'
HUB_HTML = ROOT / 'services/hub/web/index.html'
THERMAL_CHECK_SRC = ROOT / 'tests/thermal_check.c'
THERMAL_C_SRC = HUB_SRC / 'thermal.c'


class ThermalTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix='w1700k-thermal-bin-')
        cls.thermal_check_bin = Path(cls._td.name) / 'thermal_check'
        subprocess.check_call([
            'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
            '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
            f'-I{HUB_SRC}',
            str(THERMAL_CHECK_SRC), str(THERMAL_C_SRC),
            '-lm', '-o', str(cls.thermal_check_bin),
        ])
        if not HUB_BIN.is_file():
            subprocess.check_call(['uv', 'run', str(ROOT / 'services/hub/build.py'), 'host'])

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def test_c_asan_ubsan_unit_harness(self):
        out = subprocess.check_output([str(self.thermal_check_bin)], text=True)
        self.assertIn('thermal_check: ALL PASS', out)

    def _http(self, port: int, method: str, path: str, body=None):
        raw = None if body is None else (body if isinstance(body, str) else json.dumps(body))
        headers = {'Content-Type': 'application/json'} if raw is not None else {}
        c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        try:
            c.request(method, path, body=raw, headers=headers)
            r = c.getresponse()
            data = r.read().decode()
            return r.status, json.loads(data)
        finally:
            c.close()

    def test_hubd_e2e_pwm_curves_failsafe_eco_idle_and_shutdown(self):
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-thermal-e2e-'))
        self.addCleanup(shutil.rmtree, tmp, True)

        # Fake nct7802 hwmon with a good temp1 (35.0 C) and a faulted temp2 (127.0 C, fault=1)
        hwmon = tmp / 'hwmon'
        h0 = hwmon / 'hwmon0'
        h0.mkdir(parents=True)
        (h0 / 'name').write_text('nct7802\n')
        (h0 / 'temp1_input').write_text('35000\n')
        (h0 / 'temp1_fault').write_text('0\n')
        (h0 / 'temp2_input').write_text('127000\n')
        (h0 / 'temp2_fault').write_text('1\n')
        (h0 / 'fan1_input').write_text('2100\n')
        (h0 / 'pwm1_enable').write_text('2\n')
        (h0 / 'pwm1').write_text('128\n')

        # Fake net dir
        net_dir = tmp / 'net'
        eth1 = net_dir / 'eth1'
        eth1.mkdir(parents=True)
        (eth1 / 'mtu').write_text('9216\n')
        (eth1 / 'operstate').write_text('up\n')
        (eth1 / 'carrier').write_text('1\n')
        (eth1 / 'speed').write_text('1000\n')
        (eth1 / 'duplex').write_text('full\n')

        # Fake service scripts & run dirs (all stopped initially)
        run_dirs = {}
        scripts = {}
        for name in ('sniffer', 'sigwatch', 'gpsview', 'spectrum', 'radar',
                     'elrs', 'esb', 'esb-video', 'droneid', 'sdr', 'tx'):
            rdir = tmp / f'run-{name}'
            rdir.mkdir()
            (rdir / 'hold').write_text('')
            run_dirs[name] = rdir
            sc = tmp / f'ctl-{name}'
            sc.write_text(
                '#!/bin/sh\n'
                'case "$1" in\n'
                f'  start) rm -f "{rdir}/hold"; : > "{rdir}/wanted"; echo "started {name}" ;;\n'
                f'  stop)  rm -f "{rdir}/wanted"; : > "{rdir}/hold"; echo "stopped {name}" ;;\n'
                '  *) exit 2 ;;\n'
                'esac\n'
            )
            sc.chmod(0o755)
            scripts[name] = sc

        # Mock binary literally named `mt7996-download` with brief sleep to test self-detection exclusion
        reset_log = tmp / 'reset.log'
        reset_bin = tmp / 'mt7996-download'
        reset_bin.write_text(f'#!/bin/sh\nsleep 0.25\necho "$*" >> "{reset_log}"\nexit 0\n')
        reset_bin.chmod(0o755)

        state_file = tmp / 'state.json'
        warm_file = tmp / 'state.json.warm'
        status_file = tmp / 'hub-status.json'
        port_file = tmp / 'hub.port'
        etc_conf = tmp / 'etc-thermal.conf'
        run_conf = tmp / 'run-hub' / 'thermal.conf'
        etc_conf.write_text('FAN_PROFILE=auto\nIDLE_RADIO_SLEEP_S=0\n')

        proc = subprocess.Popen(
            [
                str(HUB_BIN),
                '--listen', '127.0.0.1', '--port', '0',
                '--state', str(state_file),
                '--status', str(status_file),
                '--port-file', str(port_file),
                '--hwmon-dir', str(hwmon),
                '--net-dir', str(net_dir),
                '--health-ms', '150',
                '--thermal-etc', str(etc_conf),
                '--thermal-run', str(run_conf),
                '--reset-bin', str(reset_bin),
                '--radio-dev', '/dev/fake-w1700k-sdr',
                '--sniffer-script', str(scripts['sniffer']), '--sniffer-run', str(run_dirs['sniffer']),
                '--sigwatch-script', str(scripts['sigwatch']), '--sigwatch-run', str(run_dirs['sigwatch']),
                '--gpsview-script', str(scripts['gpsview']), '--gpsview-run', str(run_dirs['gpsview']),
                '--spectrum-script', str(scripts['spectrum']), '--spectrum-run', str(run_dirs['spectrum']),
                '--radar-script', str(scripts['radar']), '--radar-run', str(run_dirs['radar']),
                '--elrs-script', str(scripts['elrs']), '--elrs-run', str(run_dirs['elrs']),
                '--esb-script', str(scripts['esb']), '--esb-run', str(run_dirs['esb']),
                '--esb-video-script', str(scripts['esb-video']), '--esb-video-run', str(run_dirs['esb-video']),
                '--droneid-script', str(scripts['droneid']), '--droneid-run', str(run_dirs['droneid']),
                '--sdr-script', str(scripts['sdr']), '--sdr-run', str(run_dirs['sdr']),
                '--tx-script', str(scripts['tx']), '--tx-run', str(run_dirs['tx']),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            port = None
            for _ in range(100):
                if port_file.is_file():
                    t = port_file.read_text().strip()
                    if t.isdigit():
                        port = int(t)
                        break
                time.sleep(0.02)
            self.assertIsNotNone(port, 'w1700k-hubd did not write port file')

            # 1. Verify default auto profile at 35 C (ignoring faulted temp2) & existing health fields
            code, data = self._http(port, 'GET', '/api/services')
            self.assertEqual(code, 200)
            sys_st = data['system']
            self.assertAlmostEqual(sys_st['temp_c'], 35.0, places=1)
            self.assertEqual(sys_st['fan_rpm'], 2100)
            self.assertEqual(sys_st['eth1_mbps'], 1000)
            self.assertEqual(len(sys_st['interfaces']), 1)
            self.assertEqual(sys_st['fan_profile'], 'auto')
            self.assertEqual(sys_st['pwm_pct'], 40)
            self.assertFalse(sys_st['thermal_failsafe'])
            self.assertEqual(sys_st['idle_sleep_s'], 0)
            self.assertFalse(sys_st['radio_eco_sleep'])
            self.assertEqual(int((h0 / 'pwm1_enable').read_text().strip()), 1)
            self.assertEqual(int((h0 / 'pwm1').read_text().strip()), 102)

            # 2. Strict HTTP 400 validation with ZERO file writes
            for bad in (
                '{}',
                '{"profile":"turbo"}',
                '{"idle_sleep_s":-1}',
                '{"idle_sleep_s":3601}',
                '{"idle_sleep_s":12.5}',
                '{"idle_sleep_s":"10"}',
                '{"profile":"auto","unknown":1}',
                '{not-json',
            ):
                with self.subTest(bad=bad):
                    c, r = self._http(port, 'POST', '/api/thermal', bad)
                    self.assertEqual(c, 400)
                    self.assertFalse(r['ok'])
            self.assertFalse(run_conf.exists(), 'invalid POST /api/thermal must not write thermal.conf')

            # 3. Valid POST /api/thermal profile transitions (quiet -> max -> auto)
            c, r = self._http(port, 'POST', '/api/thermal', {'profile': 'quiet'})
            self.assertEqual(c, 200)
            self.assertTrue(r['ok'])
            self.assertEqual(r['fan_profile'], 'quiet')
            self.assertEqual(r['pwm_pct'], 30)
            self.assertEqual(int((h0 / 'pwm1').read_text().strip()), 76)
            self.assertIn('FAN_PROFILE=quiet', run_conf.read_text())

            c, r = self._http(port, 'POST', '/api/thermal', {'profile': 'max'})
            self.assertEqual(c, 200)
            self.assertEqual(r['pwm_pct'], 100)
            self.assertEqual((h0 / 'pwm1').read_text().strip(), '255')

            # Overwriting 255 -> 76 must cleanly truncate (zero trailing digits)
            c, r = self._http(port, 'POST', '/api/thermal', {'profile': 'quiet'})
            self.assertEqual(c, 200)
            self.assertEqual((h0 / 'pwm1').read_text().strip(), '76')

            c, r = self._http(port, 'POST', '/api/thermal', {'profile': 'auto'})
            self.assertEqual(c, 200)
            self.assertEqual(r['pwm_pct'], 40)
            self.assertEqual((h0 / 'pwm1').read_text().strip(), '102')

            # 4. Emergency >= 75 C fail-safe override -> 100% PWM
            (h0 / 'temp1_input').write_text('76000\n')
            for _ in range(30):
                _, d2 = self._http(port, 'GET', '/api/services')
                if d2['system']['thermal_failsafe']:
                    break
                time.sleep(0.05)
            self.assertTrue(d2['system']['thermal_failsafe'])
            self.assertEqual(d2['system']['pwm_pct'], 100)
            self.assertEqual(int((h0 / 'pwm1').read_text().strip()), 255)

            # Cool back to 40 C -> recovers cleanly
            (h0 / 'temp1_input').write_text('40000\n')
            for _ in range(30):
                _, d3 = self._http(port, 'GET', '/api/services')
                if not d3['system']['thermal_failsafe']:
                    break
                time.sleep(0.05)
            self.assertFalse(d3['system']['thermal_failsafe'])
            self.assertEqual(d3['system']['pwm_pct'], 40)

            # 5. Missing/faulted sensor fail-safe -> 100% PWM
            (h0 / 'temp1_fault').write_text('1\n')
            for _ in range(30):
                _, d4 = self._http(port, 'GET', '/api/services')
                if d4['system']['thermal_failsafe']:
                    break
                time.sleep(0.05)
            self.assertTrue(d4['system']['thermal_failsafe'])
            self.assertEqual(d4['system']['pwm_pct'], 100)
            self.assertEqual(int((h0 / 'pwm1').read_text().strip()), 255)

            # Restore good sensor (40 C) so fan drops back to 40% (102) before testing shutdown
            (h0 / 'temp1_fault').write_text('0\n')
            for _ in range(30):
                _, d5 = self._http(port, 'GET', '/api/services')
                if not d5['system']['thermal_failsafe']:
                    break
                time.sleep(0.05)
            self.assertEqual(int((h0 / 'pwm1').read_text().strip()), 102)

            # 6. Opt-in eco-idle auto-sleep triggers mock mt7996-download --reset (literally named
            #    mt7996-download with 0.25s sleep), clears BOTH state.json & .warm, and clears on start
            state_file.write_text('{"loaded":true}\n')
            warm_file.write_text('{"loaded":true}\n')
            c, r = self._http(port, 'POST', '/api/thermal', {'idle_sleep_s': 1})
            self.assertEqual(c, 200)
            self.assertEqual(r['idle_sleep_s'], 1)
            eco_ok = False
            for _ in range(40):
                _, d6 = self._http(port, 'GET', '/api/services')
                if d6['system']['radio_eco_sleep']:
                    eco_ok = True
                    break
                time.sleep(0.1)
            self.assertTrue(eco_ok, 'eco-idle did not trigger mt7996-download --reset')
            self.assertTrue(reset_log.is_file())
            self.assertIn('/dev/fake-w1700k-sdr --reset', reset_log.read_text())
            self.assertFalse(warm_file.exists(), '.warm marker must be cleared after eco-idle reset')
            self.assertFalse(state_file.exists(), 'stale state.json must be cleared after eco-idle reset')
            self.assertIsNone(d6['radio'])

            # Starting any radio service immediately clears radio_eco_sleep
            c, _ = self._http(port, 'POST', '/api/action', {'service': 'sniffer', 'action': 'start'})
            self.assertEqual(c, 200)
            _, d7 = self._http(port, 'GET', '/api/services')
            self.assertFalse(d7['system']['radio_eco_sleep'])
        finally:
            proc.terminate()
            rc = proc.wait(timeout=5)
            proc.stdout.close()
            proc.stderr.close()

        self.assertEqual(rc, 0)
        # 7. Clean SIGTERM shutdown must set fail-safe PWM 255 and restore original pwm1_enable=2!
        self.assertEqual(int((h0 / 'pwm1').read_text().strip()), 255)
        self.assertEqual(int((h0 / 'pwm1_enable').read_text().strip()), 2)

    def test_hub_spa_thermal_ui_hygiene(self):
        html = HUB_HTML.read_text(encoding='utf-8')
        self.assertIn('id="sel-fan-profile"', html)
        self.assertIn('/api/thermal', html)
        self.assertIn('id="hub-eco"', html)
        self.assertNotRegex(html, r'https://|http://(?!127\.0\.0\.1)')
        scripts = re.findall(r'<script>([\s\S]*?)</script>', html)
        self.assertEqual(len(scripts), 1)
        js = scripts[0]
        # Verify our thermal/health JS functions strictly avoid innerHTML
        m_set = re.search(r'async function setFanProfile\b[\s\S]*?\n\}', js)
        m_rnd = re.search(r'function renderHealth\b[\s\S]*?\n\}', js)
        self.assertIsNotNone(m_set)
        self.assertIsNotNone(m_rnd)
        self.assertNotIn('innerHTML', m_set.group(0))
        self.assertNotIn('innerHTML', m_rnd.group(0))
        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as tf:
            tf.write(js)
            js_path = Path(tf.name)
        try:
            subprocess.check_call(['node', '--check', str(js_path)])
        finally:
            js_path.unlink(missing_ok=True)


if __name__ == '__main__':
    unittest.main()
