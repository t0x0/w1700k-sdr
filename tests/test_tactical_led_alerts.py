# SPDX-License-Identifier: MIT
"""End-to-end and ASAN+UBSAN tests for T2-15:
- Tactical Front Status LED modes (LED_MODE=sdr|tactical), priority arbitration
  (fault > alert > caution > ok_gps > searching), and TTL expiry in w1700k-led
- Control Hub GET/POST /api/led live mode toggle, thermal failsafe LED hint, and UI controls
- SigWatch opt-in non-blocking HTTP webhook POST delivery, CRLF/SSRF/scheme validation,
  zero-stall check against hanging receiver, per-category cooldown, sanitized status,
  tactical LED hint emission, and muted-by-default DOM-only WebAudio SPA
- tools/sandbox_deploy.py staging of rebuilt w1700k-led and etc/w1700k/led.conf.
"""
from __future__ import annotations

import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
SIGWATCH_BIN = ROOT / 'services/sigwatch/build/host/w1700k-sigwatchd'
HUB_SPA = ROOT / 'services/hub/web/index.html'
SIGWATCH_SPA = ROOT / 'services/sigwatch/web/index.html'
SIGWATCH_WRAPPER = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-sigwatch'
LED_CONF = ROOT / 'platform/rootfs/overlay/etc/w1700k/led.conf'

CC = shutil.which(os.environ.get('CC', 'gcc')) or shutil.which('cc')


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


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


def _wait_http(port: int, path: str, timeout: float = 5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            code, raw = _http_req(port, 'GET', path, timeout=1.0)
            if code == 200:
                return json.loads(raw.decode())
        except Exception:
            time.sleep(0.05)
    raise AssertionError(f'HTTP server on :{port}{path} did not become ready')


class TacticalLedAndAlertsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build_tmp = Path(tempfile.mkdtemp(prefix='w1700k-t215-bin-'))
        cls.addClassCleanup(shutil.rmtree, cls.build_tmp, True)

        if not HUB_BIN.is_file():
            subprocess.run([sys.executable, str(ROOT / 'services/hub/build.py'), 'host'],
                           check=True, cwd=ROOT)
        if not SIGWATCH_BIN.is_file():
            subprocess.run([sys.executable, str(ROOT / 'services/sigwatch/build.py'), 'host'],
                           check=True, cwd=ROOT)

        cls.led_bin = cls.build_tmp / 'w1700k-led'
        if CC:
            subprocess.run(
                [CC, '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror',
                 f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "include"}',
                 str(ROOT / 'kernel/w1700k_sdr/ledd.c'), '-lm', '-o', str(cls.led_bin)],
                check=True,
            )

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-t215-'))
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

    def _led_status(self, mode_conf: Path, mode_run: Path, hints_dir: Path, hint_file: Path | None = None) -> dict:
        args = [
            str(self.led_bin), '-', '--status',
            '--state', str(self.tmp / 'no-state.json'),
            '--done', str(self.tmp / 'no-done'),
            '--key', str(self.tmp / 'no-key'),
            '--mode-conf', str(mode_conf),
            '--mode-run', str(mode_run),
            '--hints-dir', str(hints_dir),
            '--hint-file', str(hint_file or (self.tmp / 'no-hint-file')),
        ]
        res = subprocess.run(args, capture_output=True, text=True, check=True, timeout=5)
        return json.loads(res.stdout)

    @unittest.skipUnless(CC, 'needs a C compiler')
    def test_c_asan_ubsan_tactical_led_and_webhook_unit_checks(self):
        out = self.build_tmp / 'tactical_led_webhook_check'
        cmd = [
            CC, '-std=gnu11', '-Os', '-g', '-Wall', '-Wextra', '-Werror',
            '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
            f'-I{ROOT / "kernel/w1700k_sdr"}',
            f'-I{ROOT / "services/sigwatch/src"}',
            f'-I{ROOT / "services/common/src"}',
            f'-I{ROOT / "include/uapi"}',
            f'-I{ROOT / "include"}',
            str(ROOT / 'tests/tactical_led_webhook_check.c'),
            str(ROOT / 'services/sigwatch/src/webhook.c'),
            str(ROOT / 'services/sigwatch/src/engine.c'),
            str(ROOT / 'services/sigwatch/src/rid.c'),
            str(ROOT / 'services/common/src/triband_occ.c'),
            '-lpthread', '-lm', '-o', str(out),
        ]
        subprocess.run(cmd, check=True)
        res = subprocess.run([str(out)], capture_output=True, text=True, check=True, timeout=15)
        self.assertIn('ALL TESTS PASSED', res.stdout)

    @unittest.skipUnless(CC, 'needs a C compiler')
    def test_w1700k_led_modes_priority_arbitration_and_ttl_expiry(self):
        mode_conf = self.tmp / 'led.conf'
        mode_run = self.tmp / 'run-led/mode'
        hints_dir = self.tmp / 'led-hints'
        hints_dir.mkdir()

        # 1. Default mode is sdr when config is absent or LED_MODE=sdr
        st = self._led_status(mode_conf, mode_run, hints_dir)
        self.assertEqual(st['mode'], 'sdr')
        self.assertEqual(st['tactical_state'], 'none')

        mode_conf.write_text('LED_MODE=sdr\n')
        st = self._led_status(mode_conf, mode_run, hints_dir)
        self.assertEqual(st['mode'], 'sdr')

        # 2. Switch to tactical live via runtime mode file (overrides led.conf)
        mode_run.parent.mkdir(parents=True)
        mode_run.write_text('tactical\n')
        st = self._led_status(mode_conf, mode_run, hints_dir)
        self.assertEqual(st['mode'], 'tactical')
        self.assertEqual(st['tactical_state'], 'searching')
        self.assertEqual(st['look'], 'breathing')
        self.assertEqual(st['hue'], 180)

        mono = time.monotonic()

        # 3. Priority ladder: ok_gps(2) < caution(3) < alert(4) < fault(5)
        (hints_dir / 'sigwatch').write_text(f'ok_gps 2 {mono:.3f} 15.0\n')
        st = self._led_status(mode_conf, mode_run, hints_dir)
        self.assertEqual(st['tactical_state'], 'ok_gps')
        self.assertEqual(st['hue'], 120)

        (hints_dir / 'droneid').write_text(f'caution 3 {mono:.3f} 15.0\n')
        st = self._led_status(mode_conf, mode_run, hints_dir)
        self.assertEqual(st['tactical_state'], 'caution')
        self.assertEqual(st['hue'], 35)
        self.assertEqual(st['tactical_source'], 'droneid')

        (hints_dir / 'sigwatch').write_text(f'alert 4 {mono:.3f} 15.0\n')
        st = self._led_status(mode_conf, mode_run, hints_dir)
        self.assertEqual(st['tactical_state'], 'alert')
        self.assertEqual(st['look'], 'blinking')
        self.assertEqual(st['hue'], 0)
        self.assertEqual(st['tactical_source'], 'sigwatch')

        (hints_dir / 'hub').write_text(f'fault 5 {mono:.3f} 15.0\n')
        st = self._led_status(mode_conf, mode_run, hints_dir)
        self.assertEqual(st['tactical_state'], 'fault')
        self.assertEqual(st['look'], 'blinking')
        self.assertEqual(st['hue'], 0)
        self.assertEqual(st['tactical_source'], 'hub')

        # 4. Expired fault hint (simulating crashed daemon) drops back to alert
        (hints_dir / 'hub').write_text(f'fault 5 {max(0.0, mono - 30.0):.3f} 5.0\n')
        st = self._led_status(mode_conf, mode_run, hints_dir)
        self.assertEqual(st['tactical_state'], 'alert')
        self.assertEqual(st['tactical_source'], 'sigwatch')

        # 5. All expired -> falls back cleanly to searching (slow cyan)
        (hints_dir / 'sigwatch').write_text(f'alert 4 {max(0.0, mono - 30.0):.3f} 5.0\n')
        (hints_dir / 'droneid').write_text(f'caution 3 {max(0.0, mono - 30.0):.3f} 5.0\n')
        st = self._led_status(mode_conf, mode_run, hints_dir)
        self.assertEqual(st['tactical_state'], 'searching')
        self.assertEqual(st['hue'], 180)

        # 6. Switch back to sdr live
        mode_run.write_text('sdr\n')
        st = self._led_status(mode_conf, mode_run, hints_dir)
        self.assertEqual(st['mode'], 'sdr')
        self.assertEqual(st['tactical_state'], 'none')

    def test_sigwatch_webhook_delivery_validation_ratelimit_zerostall_and_led_hints(self):
        http_port = _free_port()
        wh_port = _free_port()
        sock_path = self.tmp / 'events.sock'
        status_path = self.tmp / 'status.json'
        hints_dir = self.tmp / 'led-hints'

        received: list[tuple[str, dict]] = []
        rec_lock = threading.Lock()

        class WebhookHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                body = self.rfile.read(length).decode('utf-8')
                with rec_lock:
                    received.append((self.path, json.loads(body)))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'ok')

        wh_srv = ThreadingHTTPServer(('127.0.0.1', wh_port), WebhookHandler)
        wh_thread = threading.Thread(target=wh_srv.serve_forever, daemon=True)
        wh_thread.start()
        self.addCleanup(wh_srv.server_close)
        self.addCleanup(wh_srv.shutdown)

        proc = subprocess.Popen(
            [
                str(SIGWATCH_BIN),
                '--listen', '127.0.0.1',
                '--port', str(http_port),
                '--no-wifi', '--no-ble', '--no-dfs', '--no-gps',
                '--events-sock', str(sock_path),
                '--status', str(status_path),
                '--led-hints-dir', str(hints_dir),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.procs.append(proc)

        # 1. Disabled by default + searching LED hint written
        st = _wait_http(http_port, '/api/status')
        self.assertFalse(st['webhook_enabled'])
        self.assertEqual(st['webhook_target'], '')
        self.assertEqual(st['webhook_sent'], 0)

        hint_file = hints_dir / 'sigwatch'
        self.assertTrue(hint_file.is_file(), 'sigwatchd should emit tactical LED hint')
        self.assertTrue(hint_file.read_text().startswith('searching 1 '))

        # 2. Strict URL validation rejections -> 400
        for bad in (
            {'url': 'https://127.0.0.1:8443/hook'},
            {'url': 'http://169.254.169.254/latest/meta-data'},
            {'url': 'http://metadata.google.internal/x'},
            {'url': 'http://0.0.0.0:8080/x'},
            {'url': 'http://[fe80::1]:8080/x'},
            {'url': 'http://user:pass@127.0.0.1:8080/x'},
            {'url': 'http://2852039166/x'},
            {'url': f'http://127.0.0.1:{wh_port}/ok\r\nX-Injected: yes'},
            '{"url":"http://127.0.0.1:8080/ok\\u000d\\u000aX-Injected: yes"}',
            '{"url":"\\u0000http://169.254.169.254/"}',
            '{"url":"http://127.0.0.1:9999/ok\\u0000\\r\\nX-Bad: 1"}',
            '{"url":"http://127.0.0.1:9999/\\u',
            '{"url":"http://127.0.0.1:9999/\\u00',
        ):
            code, raw = _http_req(http_port, 'POST', '/api/webhook', bad)
            self.assertEqual(code, 400, f'expected 400 for {bad!r}, got {code}: {raw}')

        # 3. Configure valid local webhook with secret query token -> sanitized in status
        code, raw = _http_req(http_port, 'POST', '/api/webhook',
                              {'url': f'http://127.0.0.1:{wh_port}/cot?token=TOPSECRET99'})
        self.assertEqual(code, 200, raw)
        wh_st = json.loads(raw.decode())
        self.assertTrue(wh_st['enabled'])
        self.assertEqual(wh_st['target'], f'127.0.0.1:{wh_port}')
        self.assertNotIn('TOPSECRET99', raw.decode())
        self.assertNotIn('/cot', raw.decode())

        code, status_raw = _http_req(http_port, 'GET', '/api/status')
        self.assertEqual(code, 200)
        self.assertNotIn('TOPSECRET99', status_raw.decode())
        self.assertEqual(json.loads(status_raw.decode())['webhook_target'], f'127.0.0.1:{wh_port}')

        # 4. Emit DroneID event via local event bus -> triggers CAUTION LED hint & webhook POST
        def send_bus(payload: dict):
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as us:
                us.sendto(json.dumps(payload).encode(), str(sock_path))

        send_bus({
            'source': 'droneid', 'severity': 'caution', 'category': 'DRONE_RID',
            'title': 'DJI OcuSync DroneID detected', 'detail': '2.4G synthetic test',
            'freq_mhz': 2437, 'rssi': -62,
        })
        # Second identical-category event immediately -> rate-limited by >= 2 s cooldown
        send_bus({
            'source': 'droneid', 'severity': 'info', 'category': 'DRONE_RID',
            'title': 'DJI OcuSync DroneID burst', 'detail': '2.4G burst',
            'freq_mhz': 2437, 'rssi': -60,
        })

        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            with rec_lock:
                if len(received) >= 1:
                    break
            time.sleep(0.05)

        with rec_lock:
            self.assertEqual(len(received), 1, f'expected 1 delivered (2nd rate-limited), got {received}')
            req_path, payload = received[0]
        self.assertEqual(req_path, '/cot?token=TOPSECRET99')
        for key in ('ts', 'severity', 'category', 'message', 'count', 'source'):
            self.assertIn(key, payload)
        self.assertEqual(payload['category'], 'DRONE_RID')
        self.assertEqual(payload['source'], 'droneid')
        self.assertEqual(payload['severity'], 'CAUTION')

        code, wh_raw = _http_req(http_port, 'GET', '/api/webhook')
        wh_st = json.loads(wh_raw.decode())
        self.assertGreaterEqual(wh_st['sent'], 1)
        self.assertGreaterEqual(wh_st['rate_limited'], 1)

        # Verify LED hint upgraded to caution (priority 3)
        deadline = time.monotonic() + 2.5
        while time.monotonic() < deadline:
            if hint_file.read_text().startswith('caution 3 '):
                break
            time.sleep(0.05)
        self.assertTrue(hint_file.read_text().startswith('caution 3 '), hint_file.read_text())

        # Escalate to ALERT via high-severity events -> LED hint upgrades to alert 4
        send_bus({
            'source': 'elrs', 'severity': 'alert', 'category': 'RF_ATTACK',
            'title': 'High-power RF anomaly', 'detail': 'synthetic escalation',
            'freq_mhz': 2450, 'rssi': -45,
        })
        send_bus({
            'source': 'gpsd', 'severity': 'alert', 'category': 'GNSS_JAM',
            'title': 'L1 GNSS Jamming', 'detail': 'synthetic jam',
            'freq_mhz': 1575, 'rssi': -50,
        })
        deadline = time.monotonic() + 2.5
        while time.monotonic() < deadline:
            if hint_file.read_text().startswith('alert 4 '):
                break
            time.sleep(0.05)
        self.assertTrue(hint_file.read_text().startswith('alert 4 '), hint_file.read_text())

        # 5. Unreachable/hanging webhook zero-stall check!
        # Bind a TCP listener that accepts connections and NEVER sends a response.
        hang_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        hang_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        hang_sock.bind(('127.0.0.1', 0))
        hang_port = hang_sock.getsockname()[1]
        hang_sock.listen(4)
        accepted = []

        def accept_and_hang():
            hang_sock.settimeout(3.0)
            try:
                c, _ = hang_sock.accept()
                accepted.append(c)
            except OSError:
                pass

        hang_thr = threading.Thread(target=accept_and_hang, daemon=True)
        hang_thr.start()
        self.addCleanup(hang_sock.close)

        code, _ = _http_req(http_port, 'POST', '/api/webhook', {'url': f'http://127.0.0.1:{hang_port}/hang'})
        self.assertEqual(code, 200)
        code, _ = _http_req(http_port, 'POST', '/api/webhook', {'action': 'test'})
        self.assertEqual(code, 200)

        # Main HTTP loop MUST remain responsive (< 250 ms per request) while worker thread waits on hanging socket
        for _ in range(5):
            t0 = time.monotonic()
            code, _ = _http_req(http_port, 'GET', '/api/status', timeout=1.0)
            dt = time.monotonic() - t0
            self.assertEqual(code, 200)
            self.assertLess(dt, 0.25, f'sigwatchd main loop stalled for {dt:.3f}s during hanging webhook')
            time.sleep(0.05)

        for c in accepted:
            c.close()

        # 6. Clean SIGTERM must exit promptly (< 2s) even during webhook timeout and remove LED hint
        t0 = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=3.0)
        self.assertLess(time.monotonic() - t0, 2.5)
        self.assertFalse(hint_file.exists(), 'sigwatchd should clean up LED hint on shutdown')

    def test_hub_led_api_mode_toggle_and_thermal_failsafe_fault_hint(self):
        port_file = self.tmp / 'hub.port'
        led_etc = self.tmp / 'led.conf'
        led_run = self.tmp / 'run-led/mode'
        hints_dir = self.tmp / 'led-hints'
        hwmon = self.tmp / 'hwmon'
        hw0 = hwmon / 'hwmon0'
        hw0.mkdir(parents=True)
        (hw0 / 'name').write_text('nct7802\n')
        (hw0 / 'temp1_input').write_text('48000\n')
        (hw0 / 'fan1_input').write_text('3000\n')
        (hw0 / 'pwm1').write_text('128\n')
        (hw0 / 'pwm1_enable').write_text('1\n')
        led_etc.write_text('LED_MODE=sdr\n')

        proc = subprocess.Popen(
            [
                str(HUB_BIN),
                '--listen', '127.0.0.1',
                '--port', '0',
                '--port-file', str(port_file),
                '--state', str(self.tmp / 'no-state.json'),
                '--hwmon-dir', str(hwmon),
                '--thermal-etc', str(self.tmp / 'no-thermal.conf'),
                '--thermal-run', str(self.tmp / 'run-thermal.conf'),
                '--led-etc', str(led_etc),
                '--led-run-mode', str(led_run),
                '--led-hints-dir', str(hints_dir),
                '--health-ms', '150',
                '--ota-script', '/nonexistent/system-update',
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.procs.append(proc)

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not (port_file.exists() and port_file.read_text().strip()):
            time.sleep(0.02)
        port = int(port_file.read_text().strip())

        # 1. Default mode is sdr; no thermal fault hint at 48 C
        code, raw = _http_req(port, 'GET', '/api/led')
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw.decode())['mode'], 'sdr')
        self.assertFalse((hints_dir / 'hub').exists())

        code, svcs_raw = _http_req(port, 'GET', '/api/services')
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(svcs_raw.decode())['system']['led_mode'], 'sdr')

        # 2. Invalid POST /api/led -> 400
        for bad in ({'mode': 'rainbow'}, {'mode': 'sdr', 'extra': 1}, {}, 'not-json'):
            code, _ = _http_req(port, 'POST', '/api/led', bad)
            self.assertEqual(code, 400, f'expected 400 for {bad!r}')

        # 3. Live toggle to tactical -> writes /run/w1700k-led/mode & reflected in w1700k-led
        code, raw = _http_req(port, 'POST', '/api/led', {'mode': 'tactical'})
        self.assertEqual(code, 200, raw)
        self.assertEqual(json.loads(raw.decode())['mode'], 'tactical')
        self.assertEqual(led_run.read_text().strip(), 'tactical')

        if CC:
            st = self._led_status(led_etc, led_run, hints_dir)
            self.assertEqual(st['mode'], 'tactical')
            self.assertEqual(st['tactical_state'], 'searching')

        # 4. Trigger thermal failsafe (>= 75 C) -> hub writes Priority 5 fault hint overriding alert!
        (hw0 / 'temp1_input').write_text('82000\n')
        deadline = time.monotonic() + 2.5
        while time.monotonic() < deadline and not (hints_dir / 'hub').exists():
            time.sleep(0.05)
        self.assertTrue((hints_dir / 'hub').exists(), 'hubd must emit fault hint during thermal failsafe')
        self.assertTrue((hints_dir / 'hub').read_text().startswith('fault 5 '))

        if CC:
            mono = time.monotonic()
            (hints_dir / 'sigwatch').write_text(f'alert 4 {mono:.3f} 15.0\n')
            st = self._led_status(led_etc, led_run, hints_dir)
            self.assertEqual(st['tactical_state'], 'fault')
            self.assertEqual(st['tactical_source'], 'hub')

        # 5. Cool down below 72 C hysteresis clear -> hub clears fault hint
        (hw0 / 'temp1_input').write_text('55000\n')
        deadline = time.monotonic() + 2.5
        while time.monotonic() < deadline and (hints_dir / 'hub').exists():
            time.sleep(0.05)
        self.assertFalse((hints_dir / 'hub').exists(), 'hubd should clear fault hint once thermal failsafe clears')

        # 6. Toggle back to sdr
        code, raw = _http_req(port, 'POST', '/api/led', {'mode': 'sdr'})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw.decode())['mode'], 'sdr')

    def test_spa_hygiene_webaudio_muted_by_default_and_wrapper_args(self):
        # SigWatch SPA: zero innerHTML/outerHTML/document.write, zero CDNs, muted by default, node --check clean
        sw_html = SIGWATCH_SPA.read_text(encoding='utf-8')
        for forbidden in ('innerHTML', 'outerHTML', 'document.write', 'https://'):
            self.assertNotIn(forbidden, sw_html)
        self.assertNotIn('http://', sw_html.replace("'http://'", ''))
        self.assertIn('<option value="off" selected>', sw_html)
        self.assertIn("let audioMode = 'off';", sw_html)
        self.assertIn('AudioContext', sw_html)
        self.assertIn('btn-audio-test', sw_html)
        self.assertIn('audio-vol', sw_html)
        self.assertIn('./api/webhook', sw_html)
        sw_js = re.search(r'<script>(.*)</script>', sw_html, re.S).group(1)
        subprocess.run(['node', '--check'], input=sw_js, text=True, check=True)

        # Hub SPA: LED selector + /api/led + node --check clean
        hub_html = HUB_SPA.read_text(encoding='utf-8')
        self.assertIn('sel-led-mode', hub_html)
        self.assertIn('/api/led', hub_html)
        hub_js = re.search(r'<script>(.*)</script>', hub_html, re.S).group(1)
        subprocess.run(['node', '--check'], input=hub_js, text=True, check=True)

        # Default overlay led.conf preserves upstream sdr mode
        self.assertIn('LED_MODE=sdr', LED_CONF.read_text(encoding='utf-8'))

        # w1700k-sigwatch wrapper passes --webhook-url only when configured
        conf = self.tmp / 'sigwatch.conf'
        conf.write_text('SIGWATCH_PORT=57018\n')
        env = dict(
            os.environ,
            W1700K_SIGWATCH_CONF=str(conf),
            W1700K_SNIFFER_CONF=str(self.tmp / 'none1'),
            W1700K_GPSVIEW_CONF=str(self.tmp / 'none2'),
            W1700K_NETWORK_CONF=str(self.tmp / 'none3'),
            W1700K_SIGWATCH_RUN=str(self.tmp / 'run'),
        )
        r1 = subprocess.run(['sh', str(SIGWATCH_WRAPPER), 'args'], env=env, capture_output=True, text=True, check=True)
        self.assertNotIn('--webhook-url', r1.stdout.splitlines())

        conf.write_text('SIGWATCH_PORT=57018\nSIGWATCH_WEBHOOK_URL=http://10.77.0.10:8080/alert\n')
        r2 = subprocess.run(['sh', str(SIGWATCH_WRAPPER), 'args'], env=env, capture_output=True, text=True, check=True)
        args = r2.stdout.splitlines()
        self.assertIn('--webhook-url', args)
        self.assertIn('http://10.77.0.10:8080/alert', args)

    @unittest.skipUnless(os.name == 'posix', 'sandbox_deploy pack is POSIX-only')
    def test_sandbox_deploy_stages_w1700k_led_and_led_conf(self):
        spec = importlib.util.spec_from_file_location('sd_t215', ROOT / 'tools/sandbox_deploy.py')
        sd = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sd)

        scratch = self.tmp / 'scratch'
        unit_dir = scratch / 'rootfs_new_unit'
        prov = scratch / 'provision'
        sq_dir = scratch / 'sqtools'
        (unit_dir / 'root/.ssh').mkdir(parents=True)
        (unit_dir / 'etc/w1700k').mkdir(parents=True)
        (unit_dir / 'usr/sbin').mkdir(parents=True)
        prov.mkdir(parents=True)
        sq_dir.mkdir(parents=True)

        auth = b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyT215 test@example.invalid\n'
        net = b'EXPORT_ADDRESS=10.77.0.1/24\n'
        (unit_dir / 'root/.ssh/authorized_keys').write_bytes(auth)
        (unit_dir / 'etc/w1700k/network.conf').write_bytes(net)
        (prov / 'authorized_keys').write_bytes(auth)
        (prov / 'network.conf').write_bytes(net)
        for name in ('mksquashfs', 'unsquashfs'):
            p = sq_dir / name
            p.write_text('#!/bin/sh\n', encoding='utf-8')
            p.chmod(0o755)

        def fake_mksquashfs(cmd):
            Path(cmd[2]).write_bytes(b'hsqsFAKE')

        with mock.patch.object(sd.subprocess, 'check_call', side_effect=fake_mksquashfs), \
                mock.patch.object(sd, 'verify_squashfs_image', return_value=(b'hsqsFAKE', '0' * 64, 12)):
            sd.cmd_pack(scratch, with_tx=False)

        self.assertTrue((unit_dir / 'etc/w1700k/led.conf').is_file())
        self.assertIn('LED_MODE=sdr', (unit_dir / 'etc/w1700k/led.conf').read_text(encoding='utf-8'))
        if (ROOT / sd.LED_BINARY).is_file():
            self.assertTrue((unit_dir / 'usr/sbin/w1700k-led').is_file())
            self.assertEqual((unit_dir / 'usr/sbin/w1700k-led').read_bytes(), (ROOT / sd.LED_BINARY).read_bytes())


if __name__ == '__main__':
    unittest.main()
