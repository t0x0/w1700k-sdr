# SPDX-License-Identifier: MIT
"""Tests for the single HTTP control hub (w1700k-hubd / w1700k-hub) and
unit-side Wideband SDR launcher (w1700k-sdrd / w1700k-sdr).

Validates:
  1. HTTP SPA serving (`GET /`), `/api/services` and `/api/status` live JSON assembly for all 5
     services (`sniffer`, `elrs`, `esb`, `droneid`, `sdr`).
  2. Launching & stopping each of the 5 services and `all` via `POST /api/action` (fork/execv),
     including validated Wideband SDR launch parameters (`band`, `rate`, `lo_hz`, `packing`, `dst_ip`).
  3. Non-blocking async script execution (GET stays responsive during a slow action, concurrent
     action returns 409 Conflict) and stale state.json crash resilience.
  4. HTTP hardening: invalid service/action (400), oversized body (413), negative/duplicate
     Content-Length (400), Transfer-Encoding: chunked (501), malformed JSON files ignored,
     and source hygiene (no `+= snprintf`, no `system()`/`popen()`).
  5. `w1700k-sdrd --dry-run` packing & argv selection, `w1700k-hub` isolated config extraction,
     `w1700k-sdr` script, BusyBox `sh -n`, and rootfs/inittab/build wiring.
"""
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HUB_SRC = ROOT / 'services/hub/src'
HUB_BIN = ROOT / 'services/hub/build/host/w1700k-hubd'
SDRD_BIN = ROOT / 'services/hub/build/host/w1700k-sdrd'
HUB_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-hub'
SDR_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-sdr'
ESB_VIDEO_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-esb-video'


def run_hub_cli(*args, timeout=10):
    return subprocess.run([str(HUB_BIN), *args], capture_output=True, text=True, timeout=timeout)


def run_sdrd_cli(*args, timeout=10):
    return subprocess.run([str(SDRD_BIN), *args], capture_output=True, text=True, timeout=timeout)


@unittest.skipUnless(HUB_BIN.is_file(), f'build {HUB_BIN} first (uv run services/hub/build.py host)')
class HubServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-hub-test-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.log = self.tmp / 'actions.log'
        self.log.write_text('')
        self.state_file = self.tmp / 'state.json'
        self.status_file = self.tmp / 'hub-status.json'
        self.port_file = self.tmp / 'port'

        self.run_dirs = {}
        self.scripts = {}
        for name in ('sniffer', 'sigwatch', 'gpsview', 'spectrum', 'radar', 'elrs', 'esb', 'esb-video', 'droneid', 'sdr'):
            rdir = self.tmp / f'run-{name}'
            rdir.mkdir()
            (rdir / 'hold').write_text('')
            self.run_dirs[name] = rdir

            sc = self.tmp / f'ctl-{name}'
            sc.write_text(
                '#!/bin/sh\n'
                f'echo "{name}:$*" >> "{self.log}"\n'
                'case "$1" in\n'
                f'  start) rm -f "{rdir}/hold"; : > "{rdir}/wanted"; echo "started {name}" ;;\n'
                f'  stop)  rm -f "{rdir}/wanted" "{rdir}/status.json"; : > "{rdir}/hold"; echo "stopped {name}" ;;\n'
                '  *)     echo "bad arg $1" >&2; exit 2 ;;\n'
                'esac\n'
            )
            sc.chmod(0o755)
            self.scripts[name] = sc

        self.gps_state = self.tmp / 'gps-state'
        self.gps_state.write_text('off off off\n')
        self.gps_script = self.tmp / 'ctl-gps'
        self.gps_script.write_text(
            '#!/bin/sh\n'
            f'echo "gps:$*" >> "{self.log}"\n'
            f'read -r g s p < "{self.gps_state}"\n'
            'case "$1" in\n'
            '  status) echo "gps=$g"; echo "start=$s"; echo "port=$p" ;;\n'
            '  on)     g=on; [ "${2:-}" = "--keep" ] && s=on; echo "$g $s $p" > "' + str(self.gps_state) + '"; echo "gps=$g"; echo "start=$s" ;;\n'
            '  off)    g=off; [ "${2:-}" = "--keep" ] && s=off; echo "$g $s $p" > "' + str(self.gps_state) + '"; echo "gps=$g"; echo "start=$s" ;;\n'
            '  *)      exit 2 ;;\n'
            'esac\n'
        )
        self.gps_script.chmod(0o755)

        self.efr32_script = self.tmp / 'w1700k-efr32'
        self.efr32_state = self.tmp / 'efr32.state'
        self.efr32_state.write_text('efr32=off\nstart=off\nport=off\n')
        self.efr32_script.write_text(
            '#!/bin/sh\n'
            f'SF={self.efr32_state}\n'
            'case "$1" in\n'
            '  status) cat "$SF" ;;\n'
            '  on)\n'
            '    cur_start=$(sed -n "s/^start=//p" "$SF")\n'
            '    [ "$2" = "--keep" ] && cur_start=on\n'
            '    printf "efr32=on\\nstart=%s\\nport=off\\n" "$cur_start" > "$SF" ;;\n'
            '  off)\n'
            '    cur_start=$(sed -n "s/^start=//p" "$SF")\n'
            '    [ "$2" = "--keep" ] && cur_start=off\n'
            '    printf "efr32=off\\nstart=%s\\nport=off\\n" "$cur_start" > "$SF" ;;\n'
            '  *) exit 2 ;;\n'
            'esac\n'
        )
        self.efr32_script.chmod(0o755)

        self.proc = subprocess.Popen(
            [
                str(HUB_BIN),
                '--listen', '127.0.0.1', '--port', '0',
                '--state', str(self.state_file),
                '--status', str(self.status_file),
                '--port-file', str(self.port_file),
                '--gps-script', str(self.gps_script),
                '--efr32-script', str(self.efr32_script),
                '--sniffer-script', str(self.scripts['sniffer']),
                '--sniffer-run', str(self.run_dirs['sniffer']),
                '--sniffer-port', '57012',
                '--sigwatch-script', str(self.scripts['sigwatch']),
                '--sigwatch-run', str(self.run_dirs['sigwatch']),
                '--sigwatch-port', '57018',
                '--gpsview-script', str(self.scripts['gpsview']),
                '--gpsview-run', str(self.run_dirs['gpsview']),
                '--gpsview-port', '57019',
                '--gpsview-raw-port', '57020',
                '--spectrum-script', str(self.scripts['spectrum']),
                '--spectrum-run', str(self.run_dirs['spectrum']),
                '--spectrum-port', '57022',
                '--radar-script', str(self.scripts['radar']),
                '--radar-run', str(self.run_dirs['radar']),
                '--radar-port', '57023',
                '--elrs-script', str(self.scripts['elrs']),
                '--elrs-run', str(self.run_dirs['elrs']),
                '--elrs-port', '57013',
                '--esb-script', str(self.scripts['esb']),
                '--esb-run', str(self.run_dirs['esb']),
                '--esb-pcap-port', '57014',
                '--esb-http-port', '57015',
                '--esb-video-script', str(self.scripts['esb-video']),
                '--esb-video-run', str(self.run_dirs['esb-video']),
                '--esb-video-port', '57017',
                '--droneid-script', str(self.scripts['droneid']),
                '--droneid-run', str(self.run_dirs['droneid']),
                '--droneid-port', '57016',
                '--sdr-script', str(self.scripts['sdr']),
                '--sdr-run', str(self.run_dirs['sdr']),
                '--sdr-port', '7700',
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(self._stop_proc)

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self.port_file.is_file() and self.port_file.read_text().strip().isdigit():
                self.port = int(self.port_file.read_text().strip())
                if self.port > 0:
                    break
            time.sleep(0.02)
        else:
            self.fail('w1700k-hubd did not write bound port file')

    def _stop_proc(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()

    def request(self, method, path, body=None, headers=None, timeout=5):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=timeout)
        try:
            c.request(method, path, body=body, headers=headers or {})
            r = c.getresponse()
            data = r.read()
            return r.status, data
        finally:
            c.close()

    def test_spa_and_initial_services_listing(self):
        status, html = self.request('GET', '/')
        self.assertEqual(status, 200)
        self.assertIn(b'w1700k SDR Control Hub', html)
        self.assertIn(b'Wideband SDR', html)
        self.assertIn(b'/api/services', html)
        self.assertIn(b'/api/action', html)
        # Status file reports listening with bound ephemeral port
        st_hub = json.loads(self.status_file.read_text())
        self.assertEqual(st_hub['state'], 'listening')
        self.assertEqual(st_hub['listen'], f'127.0.0.1:{self.port}')

        status, raw = self.request('GET', '/api/services')
        self.assertEqual(status, 200)
        data = json.loads(raw)
        self.assertIsNone(data['active'])
        self.assertFalse(data['host_stream'])
        self.assertIsNone(data['radio'])
        svcs = {s['id']: s for s in data['services']}
        self.assertEqual(set(svcs.keys()), {'sniffer', 'sigwatch', 'gpsview', 'spectrum', 'radar', 'elrs', 'esb', 'esb-video', 'droneid', 'sdr'})
        self.assertEqual(svcs['sniffer']['spa_port'], 0)
        self.assertEqual(svcs['sniffer']['pcap_port'], 57012)
        self.assertEqual(svcs['sigwatch']['spa_port'], 57018)
        self.assertEqual(svcs['sigwatch']['pcap_port'], 0)
        self.assertEqual(svcs['gpsview']['spa_port'], 57019)
        self.assertEqual(svcs['gpsview']['pcap_port'], 57020)
        self.assertEqual(svcs['spectrum']['spa_port'], 57022)
        self.assertEqual(svcs['spectrum']['pcap_port'], 0)
        self.assertEqual(svcs['radar']['spa_port'], 57023)
        self.assertEqual(svcs['radar']['pcap_port'], 0)
        self.assertEqual(svcs['elrs']['spa_port'], 57013)
        self.assertEqual(svcs['esb']['spa_port'], 57015)
        self.assertEqual(svcs['esb']['pcap_port'], 57014)
        self.assertEqual(svcs['esb-video']['spa_port'], 57017)
        self.assertEqual(svcs['esb-video']['pcap_port'], 0)
        self.assertEqual(svcs['droneid']['spa_port'], 57016)
        self.assertEqual(svcs['sdr']['pcap_port'], 7700)
        for s in svcs.values():
            self.assertEqual(s['state'], 'stopped')
            self.assertTrue(s['held'])

        # /api/status alias matches
        status2, raw2 = self.request('GET', '/api/status')
        self.assertEqual(status2, 200)
        self.assertEqual(len(json.loads(raw2)['services']), 10)
        self.assertEqual(data['gps_hw'], {'available': True, 'gps': 'off', 'start': 'off', 'port': 'off'})

    def test_gps_toggle_and_boot_keep_controls(self):
        # Turn GPS on with boot persistence (--keep)
        code, raw = self.request(
            'POST', '/api/action',
            body=json.dumps({'service': 'gps', 'action': 'on', 'keep': True}),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code, 200, raw)
        self.assertTrue(json.loads(raw)['ok'])
        _, sraw = self.request('GET', '/api/services')
        self.assertEqual(json.loads(sraw)['gps_hw'], {'available': True, 'gps': 'on', 'start': 'on', 'port': 'off'})

        # Turn GPS off without clearing boot switch
        code, raw = self.request(
            'POST', '/api/action',
            body=json.dumps({'service': 'gps', 'action': 'off', 'keep': False}),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code, 200, raw)
        _, sraw2 = self.request('GET', '/api/services')
        self.assertEqual(json.loads(sraw2)['gps_hw'], {'available': True, 'gps': 'off', 'start': 'on', 'port': 'off'})

        # Turn GPS off AND disable auto-on at boot (--keep)
        code, raw = self.request(
            'POST', '/api/action',
            body=json.dumps({'service': 'gps', 'action': 'off', 'keep': True}),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code, 200, raw)
        _, sraw3 = self.request('GET', '/api/services')
        self.assertEqual(json.loads(sraw3)['gps_hw'], {'available': True, 'gps': 'off', 'start': 'off', 'port': 'off'})

    def test_efr32_toggle_and_boot_keep_controls(self):
        code, raw = self.request(
            'POST', '/api/action',
            body=json.dumps({'service': 'efr32', 'action': 'on', 'keep': True}),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code, 200, raw)
        self.assertTrue(json.loads(raw)['ok'])
        _, sraw = self.request('GET', '/api/services')
        self.assertEqual(json.loads(sraw)['efr32_hw'], {'available': True, 'efr32': 'on', 'start': 'on', 'port': 'off'})

        code, raw = self.request(
            'POST', '/api/action',
            body=json.dumps({'service': 'efr32', 'action': 'off', 'keep': False}),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code, 200, raw)
        _, sraw2 = self.request('GET', '/api/services')
        self.assertEqual(json.loads(sraw2)['efr32_hw'], {'available': True, 'efr32': 'off', 'start': 'on', 'port': 'off'})

        code, raw = self.request(
            'POST', '/api/action',
            body=json.dumps({'service': 'efr32', 'action': 'off', 'keep': True}),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code, 200, raw)
        _, sraw3 = self.request('GET', '/api/services')
        self.assertEqual(json.loads(sraw3)['efr32_hw'], {'available': True, 'efr32': 'off', 'start': 'off', 'port': 'off'})

    def test_launch_stop_all_six_services_and_stale_state_resilience(self):
        for svc_id in ('sigwatch', 'gpsview', 'elrs', 'esb', 'esb-video', 'droneid', 'sniffer', 'sdr'):
            with self.subTest(service=svc_id):
                code, raw = self.request(
                    'POST', '/api/action',
                    body=json.dumps({'service': svc_id, 'action': 'start'}),
                    headers={'Content-Type': 'application/json'},
                )
                self.assertEqual(code, 200, raw)
                resp = json.loads(raw)
                self.assertTrue(resp['ok'])
                self.assertEqual(resp['service'], svc_id)
                self.assertEqual(resp['action'], 'start')
                self.assertEqual(resp['exit_code'], 0)
                self.assertIn(f'started {svc_id}', resp['output'])

                # Wanted exists & hold removed -> state becomes "starting"
                _, sraw = self.request('GET', '/api/services')
                svcs = {s['id']: s for s in json.loads(sraw)['services']}
                self.assertEqual(svcs[svc_id]['state'], 'starting')
                self.assertFalse(svcs[svc_id]['held'])

                # Regression: stale state.json + status.json WITHOUT a running daemon process
                # must NOT falsely mark a crashed daemon as running=True.
                self.state_file.write_text(json.dumps({
                    'session': svc_id,
                    'busy': f'stale {svc_id}',
                }))
                (self.run_dirs[svc_id] / 'status.json').write_text(json.dumps({
                    'state': 'sniffing', 'rate_msps': 160, 'lo_hz': 2442000000, 'packets': 42,
                }))
                _, sraw2 = self.request('GET', '/api/services')
                svcs2 = {s['id']: s for s in json.loads(sraw2)['services']}
                self.assertFalse(svcs2[svc_id]['running'], 'crashed daemon must not report running=True')
                self.assertIsNone(svcs2[svc_id]['status'])

                # Stop this daemon
                self.state_file.unlink(missing_ok=True)
                code_s, raw_s = self.request(
                    'POST', '/api/action',
                    body=json.dumps({'service': svc_id, 'action': 'stop'}),
                    headers={'Content-Type': 'application/json'},
                )
                self.assertEqual(code_s, 200, raw_s)
                self.assertTrue(json.loads(raw_s)['ok'])
                _, sraw3 = self.request('GET', '/api/services')
                svcs3 = {s['id']: s for s in json.loads(sraw3)['services']}
                self.assertEqual(svcs3[svc_id]['state'], 'stopped')

        # Stop all invokes all 5 stop scripts (including sdr)
        self.log.write_text('')
        code_a, raw_a = self.request(
            'POST', '/api/action',
            body=json.dumps({'service': 'all', 'action': 'stop'}),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code_a, 200, raw_a)
        self.assertEqual(
            self.log.read_text().splitlines(),
            ['sniffer:stop', 'sigwatch:stop', 'gpsview:stop', 'spectrum:stop', 'radar:stop', 'elrs:stop', 'esb:stop', 'esb-video:stop', 'droneid:stop', 'sdr:stop'],
        )

    def test_sdr_launch_override_options_and_validation(self):
        # Valid SDR launch parameters (including link_mbps & iface) write override.conf cleanly
        code, raw = self.request(
            'POST', '/api/action',
            body=json.dumps({
                'service': 'sdr', 'action': 'start',
                'band': 2, 'rate': 320, 'lo_hz': 6105000000, 'packing': 'half',
                'dst_ip': '10.77.0.20', 'link_mbps': 2500, 'iface': 'eth2',
            }),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code, 200, raw)
        ov = (self.run_dirs['sdr'] / 'override.conf').read_text()
        for line in ('SDR_BAND=2', 'SDR_RATE=320', 'SDR_LO=6105000000', 'SDR_PACKING=half',
                     'SDR_DST_IP=10.77.0.20', 'SDR_LINK_MBPS=2500', 'SDR_IFACE=eth2'):
            self.assertIn(line, ov)

        # Omitting link_mbps (blank Link Cap in Hub UI) must NOT write SDR_LINK_MBPS=,
        # preserving any persistent SDR_LINK_MBPS in /etc/w1700k/sdr.conf while clearing prior UI cap
        code, raw = self.request(
            'POST', '/api/action',
            body=json.dumps({
                'service': 'sdr', 'action': 'start',
                'band': 1, 'rate': 160, 'packing': 'auto',
            }),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code, 200, raw)
        ov_blank = (self.run_dirs['sdr'] / 'override.conf').read_text()
        self.assertNotIn('SDR_LINK_MBPS', ov_blank)
        self.assertIn('SDR_IFACE=eth2\n', ov_blank)

        # Explicit link_mbps=0 writes empty SDR_LINK_MBPS= to force-uncap over sdr.conf
        code, raw = self.request(
            'POST', '/api/action',
            body=json.dumps({
                'service': 'sdr', 'action': 'start',
                'band': 1, 'rate': 160, 'packing': 'auto', 'link_mbps': 0,
            }),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code, 200, raw)
        ov_clr = (self.run_dirs['sdr'] / 'override.conf').read_text()
        self.assertIn('SDR_LINK_MBPS=\n', ov_clr)
        self.assertIn('SDR_IFACE=eth2\n', ov_clr)

        # Invalid SDR options are rejected with 400 before invoking script
        self.log.write_text('')
        for bad in [
            {'service': 'sdr', 'action': 'start', 'band': 5},
            {'service': 'sdr', 'action': 'start', 'rate': 200},
            {'service': 'sdr', 'action': 'start', 'packing': 'bad;rm'},
            {'service': 'sdr', 'action': 'start', 'dst_ip': 'not-an-ip'},
            {'service': 'sdr', 'action': 'start', 'lo_hz': 1000},
            {'service': 'sdr', 'action': 'start', 'band': 0, 'lo_hz': 5250000000},
            {'service': 'sdr', 'action': 'start', 'rate': 320, 'packing': 'full'},
            {'service': 'sdr', 'action': 'start', 'rate': 80, 'packing': 'split'},
            {'service': 'sdr', 'action': 'start', 'link_mbps': 5},
            {'service': 'sdr', 'action': 'start', 'link_mbps': -1},
            {'service': 'sdr', 'action': 'start', 'link_mbps': 200000},
            {'service': 'sdr', 'action': 'start', 'link_mbps': 'fast'},
            {'service': 'sdr', 'action': 'start', 'iface': '..'},
            {'service': 'sdr', 'action': 'start', 'iface': '.'},
            {'service': 'sdr', 'action': 'start', 'iface': '-x'},
            {'service': 'sdr', 'action': 'start', 'iface': 'lo'},
            {'service': 'sdr', 'action': 'start', 'iface': 'a..b'},
            {'service': 'sdr', 'action': 'start', 'iface': '../etc'},
            {'service': 'sdr', 'action': 'start', 'iface': '-eth1'},
            {'service': 'sdr', 'action': 'start', 'iface': 'eth1;id'},
        ]:
            with self.subTest(bad=bad):
                code, _ = self.request('POST', '/api/action', body=json.dumps(bad),
                                       headers={'Content-Type': 'application/json'})
                self.assertEqual(code, 400)
        self.assertEqual(self.log.read_text(), '')

        # Starting SDR with no inline override fields preserves existing override.conf
        # (e.g. saved via /api/config/sdr or restored from /durable); explicit reset is POST /api/config/sdr {"values":{}}.
        code, _ = self.request('POST', '/api/config/sdr',
                               body=json.dumps({'values': {'SDR_BAND': '0', 'SDR_GAIN': '3,9'}}),
                               headers={'Content-Type': 'application/json'})
        self.assertEqual(code, 200)
        code, _ = self.request('POST', '/api/action',
                               body=json.dumps({'service': 'sdr', 'action': 'start'}),
                               headers={'Content-Type': 'application/json'})
        self.assertEqual(code, 200)
        ov_kept = (self.run_dirs['sdr'] / 'override.conf').read_text()
        self.assertIn('SDR_BAND=0', ov_kept)
        self.assertIn('SDR_GAIN=3,9', ov_kept)

        # Inline SDR start options also preserve SDR_GAIN from override.conf
        code, _ = self.request('POST', '/api/action',
                               body=json.dumps({'service': 'sdr', 'action': 'start', 'band': 1, 'rate': 160}),
                               headers={'Content-Type': 'application/json'})
        self.assertEqual(code, 200)
        ov_inline = (self.run_dirs['sdr'] / 'override.conf').read_text()
        self.assertIn('SDR_BAND=1', ov_inline)
        self.assertIn('SDR_GAIN=3,9', ov_inline)

        # Explicit reset via POST /api/config/sdr {"values":{}} unlinks override.conf
        code, _ = self.request('POST', '/api/config/sdr',
                               body=json.dumps({'values': {}}),
                               headers={'Content-Type': 'application/json'})
        self.assertEqual(code, 200)
        self.assertFalse((self.run_dirs['sdr'] / 'override.conf').exists())

    def test_async_nonblocking_action_and_conflict_guard(self):
        # Replace elrs stub with a 0.6 s slow script
        self.scripts['elrs'].write_text('#!/bin/sh\nsleep 0.6\necho "slow ok"\n')
        self.scripts['elrs'].chmod(0o755)
        result = {}

        def run_slow():
            result['res'] = self.request(
                'POST', '/api/action',
                body=json.dumps({'service': 'elrs', 'action': 'start'}),
                headers={'Content-Type': 'application/json'},
            )

        t = threading.Thread(target=run_slow)
        t.start()
        time.sleep(0.15)
        # While slow script runs, GET /api/services MUST respond immediately (non-blocking)
        t0 = time.monotonic()
        code_g, raw_g = self.request('GET', '/api/services')
        dt = time.monotonic() - t0
        self.assertEqual(code_g, 200)
        self.assertTrue(json.loads(raw_g)['busy'])
        self.assertLess(dt, 0.35, 'GET /api/services must not block while an action script runs')
        # A second concurrent POST /api/action returns 409 Conflict
        code_c, _ = self.request(
            'POST', '/api/action',
            body=json.dumps({'service': 'esb', 'action': 'stop'}),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(code_c, 409)
        t.join(timeout=5)
        self.assertEqual(result['res'][0], 200)
        self.assertIn('slow ok', json.loads(result['res'][1])['output'])

    def test_http_hardening_and_malformed_json_resilience(self):
        # Invalid service names (including shell injection attempts) rejected with 400
        for bad_body in [
            '{"service":"sniffer; id","action":"start"}',
            '{"service":"../etc/passwd","action":"start"}',
            '{"service":"all","action":"start"}',
            '{"service":"elrs","action":"restart"}',
            '{"service":"elrs"}',
            '{"note":"\\"service\\":\\"elrs\\",\\"action\\":\\"start\\""}',
        ]:
            with self.subTest(body=bad_body):
                code, _ = self.request('POST', '/api/action', body=bad_body,
                                       headers={'Content-Type': 'application/json'})
                self.assertEqual(code, 400)
        self.assertEqual(self.log.read_text(), '', 'rejected requests must never invoke any script')

        # Malformed/corrupt state.json must NOT break /api/services JSON
        self.state_file.write_text('{corrupt"unbalanced')
        code, raw = self.request('GET', '/api/services')
        self.assertEqual(code, 200)
        self.assertIsNone(json.loads(raw)['radio'])
        self.state_file.unlink()

        # Oversized body -> 413
        code, _ = self.request('POST', '/api/action', body='x' * 5000,
                               headers={'Content-Type': 'application/json'})
        self.assertEqual(code, 413)

        # Negative & duplicate Content-Length -> 400; Transfer-Encoding: chunked -> 501
        with socket.create_connection(('127.0.0.1', self.port), timeout=2) as s:
            s.sendall(b'POST /api/action HTTP/1.1\r\nHost: localhost\r\nContent-Length: -1\r\n\r\n')
            self.assertIn(b'400 Bad Request', s.recv(512))
        with socket.create_connection(('127.0.0.1', self.port), timeout=2) as s:
            s.sendall(b'POST /api/action HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}')
            self.assertIn(b'400 Bad Request', s.recv(512))
        with socket.create_connection(('127.0.0.1', self.port), timeout=2) as s:
            s.sendall(b'POST /api/action HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n')
            self.assertIn(b'501 Not Implemented', s.recv(512))

        # Unknown route -> 404; CORS preflight -> 204
        code, _ = self.request('GET', '/does-not-exist')
        self.assertEqual(code, 404)
        code, _ = self.request('OPTIONS', '/api/action')
        self.assertEqual(code, 204)

    def test_dynamic_tx_tile_present_only_when_installed(self):
        # Default hub instance has no --tx-script (or non-existent /usr/sbin/w1700k-tx): tx is hidden
        code, body = self.request('GET', '/api/services')
        self.assertEqual(code, 200)
        ids = [s['id'] for s in json.loads(body)['services']]
        self.assertNotIn('tx', ids)
        code, _ = self.request('POST', '/api/action',
                               json.dumps({'service': 'tx', 'action': 'start'}).encode(),
                               {'Content-Type': 'application/json'})
        self.assertEqual(code, 400)

        # Spawn a second hubd instance with an executable --tx-script
        tx_run = self.tmp / 'run-tx'
        tx_run.mkdir()
        (tx_run / 'hold').write_text('')
        tx_sc = self.tmp / 'ctl-tx'
        tx_sc.write_text(
            '#!/bin/sh\n'
            'case "$1" in\n'
            f'  start) rm -f "{tx_run}/hold"; : > "{tx_run}/wanted"; '
            f'printf \'{{"band":0,"freq_mhz":2442,"mode":"loopback","dma_tx":true,"tx_bytes":4096}}\' > "{tx_run}/status.json" ;;\n'
            f'  stop)  rm -f "{tx_run}/wanted" "{tx_run}/status.json"; : > "{tx_run}/hold" ;;\n'
            '  *) exit 2 ;;\n'
            'esac\n'
        )
        tx_sc.chmod(0o755)
        pf = self.tmp / 'tx-hub-port'
        ctl_cmds = []
        ctl_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ctl_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ctl_srv.bind(('127.0.0.1', 0))
        ctl_port = ctl_srv.getsockname()[1]
        ctl_srv.listen(4)
        ctl_srv.settimeout(0.1)
        stop_ctl = threading.Event()

        def serve_ctl():
            while not stop_ctl.is_set():
                try:
                    c, _ = ctl_srv.accept()
                except socket.timeout:
                    continue
                with c:
                    line = c.recv(1024).decode('utf-8', 'replace').strip()
                    if line:
                        ctl_cmds.append(json.loads(line))
                        c.sendall(b'{"ok":true}\n')

        ctl_thread = threading.Thread(target=serve_ctl, daemon=True)
        ctl_thread.start()
        p = subprocess.Popen(
            [
                str(HUB_BIN), '--listen', '127.0.0.1', '--port', '0',
                '--state', str(self.tmp / 'tx-state.json'),
                '--status', str(self.tmp / 'tx-hub-status.json'),
                '--port-file', str(pf),
                '--tx-script', str(tx_sc), '--tx-run', str(tx_run),
                '--tx-iq-port', '7701', '--tx-ctl-port', str(ctl_port),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.monotonic() + 5.0
            port = 0
            while time.monotonic() < deadline:
                if pf.is_file() and pf.read_text().strip().isdigit():
                    port = int(pf.read_text().strip())
                    if port > 0:
                        break
                time.sleep(0.02)
            self.assertGreater(port, 0)

            def req(method, path, payload=None):
                c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                try:
                    hdrs = {'Content-Type': 'application/json'} if payload is not None else {}
                    c.request(method, path, body=payload, headers=hdrs)
                    r = c.getresponse()
                    return r.status, r.read()
                finally:
                    c.close()

            code, body = req('GET', '/api/services')
            self.assertEqual(code, 200)
            svcs = {s['id']: s for s in json.loads(body)['services']}
            self.assertIn('tx', svcs)
            self.assertEqual(svcs['tx']['pcap_port'], 7701)
            self.assertEqual(svcs['tx']['spa_port'], ctl_port)
            self.assertEqual(svcs['tx']['tx_cfg'], {'mode': 'loopback', 'band': 0})

            # Live mode & band change without reboot or restart
            code, raw = req('POST', '/api/action',
                            json.dumps({'service': 'tx', 'action': 'config', 'mode': 'digital', 'band': 2}).encode())
            self.assertEqual(code, 200, raw)
            resp = json.loads(raw)
            self.assertEqual((resp['ok'], resp['live'], resp['mode'], resp['band']), (True, True, 'digital', 2))
            self.assertEqual(ctl_cmds[-1], {'cmd': 'config', 'mode': 'digital', 'band': 2})
            _, body = req('GET', '/api/services')
            tx = {s['id']: s for s in json.loads(body)['services']}['tx']
            self.assertEqual(tx['tx_cfg'], {'mode': 'digital', 'band': 2})

            # Live antenna (full RF) mode switch also accepted cleanly
            code, raw = req('POST', '/api/action',
                            json.dumps({'service': 'tx', 'action': 'config', 'mode': 'antenna', 'band': 1}).encode())
            self.assertEqual(code, 200, raw)
            resp = json.loads(raw)
            self.assertEqual((resp['ok'], resp['live'], resp['mode'], resp['band']), (True, True, 'antenna', 1))

            # Invalid mode or band rejected with 400
            for bad in ({'service': 'tx', 'action': 'config', 'mode': 'invalid'},
                        {'service': 'tx', 'action': 'config', 'band': 3}):
                code, _ = req('POST', '/api/action', json.dumps(bad).encode())
                self.assertEqual(code, 400, bad)

            code, raw = req('POST', '/api/action',
                            json.dumps({'service': 'tx', 'action': 'start', 'mode': 'loopback', 'band': 1}).encode())
            self.assertEqual(code, 200, raw)
            self.assertTrue(json.loads(raw)['ok'])
            _, body = req('GET', '/api/services')
            tx = {s['id']: s for s in json.loads(body)['services']}['tx']
            self.assertTrue(tx['wanted'])
            self.assertFalse(tx['held'])
            self.assertEqual(tx['state'], 'starting')
            self.assertEqual(tx['tx_cfg'], {'mode': 'loopback', 'band': 1})

            code, html = req('GET', '/')
            self.assertEqual(code, 200)
            self.assertIn(b'INTERLOCK:', html)
            self.assertIn(b'data-tx-field="mode"', html)
            self.assertIn(b'driver=w1700k,tx_host=', html)

            code, raw = req('POST', '/api/action', json.dumps({'service': 'tx', 'action': 'stop'}).encode())
            self.assertEqual(code, 200, raw)
            self.assertTrue(json.loads(raw)['ok'])
            _, body = req('GET', '/api/services')
            tx = {s['id']: s for s in json.loads(body)['services']}['tx']
            self.assertFalse(tx['wanted'])
            self.assertTrue(tx['held'])
        finally:
            stop_ctl.set()
            ctl_thread.join(timeout=2)
            ctl_srv.close()
            p.terminate()
            p.wait(timeout=5)
            p.stdout.close()
            p.stderr.close()

    def _spawn_custom_hub(self, extra_args):
        pf = self.tmp / f'custom-port-{time.monotonic_ns()}'
        p = subprocess.Popen(
            [
                str(HUB_BIN), '--listen', '127.0.0.1', '--port', '0',
                '--state', str(self.tmp / 'custom-state.json'),
                '--status', str(self.tmp / 'custom-status.json'),
                '--port-file', str(pf),
                *extra_args,
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.monotonic() + 5.0
        port = 0
        while time.monotonic() < deadline:
            if pf.is_file() and pf.read_text().strip().isdigit():
                port = int(pf.read_text().strip())
                if port > 0:
                    break
            time.sleep(0.02)
        if port <= 0:
            p.terminate()
            p.wait(timeout=5)
            p.stdout.close()
            p.stderr.close()
            self.fail('custom w1700k-hubd did not bind')

        def cleanup():
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            p.stdout.close()
            p.stderr.close()

        self.addCleanup(cleanup)

        def req(method, path, payload=None):
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                hdrs = {'Content-Type': 'application/json'} if payload is not None else {}
                c.request(method, path, body=payload, headers=hdrs)
                r = c.getresponse()
                return r.status, r.read()
            finally:
                c.close()

        return req

    def test_hardware_health_telemetry_and_ota_confirm(self):
        hwmon = self.tmp / 'hwmon'
        (hwmon / 'hwmon0').mkdir(parents=True)
        (hwmon / 'hwmon0' / 'name').write_text('coretemp\n')
        (hwmon / 'hwmon0' / 'temp1_input').write_text('99000\n')
        (hwmon / 'hwmon1').mkdir(parents=True)
        (hwmon / 'hwmon1' / 'name').write_text('nct7802\n')
        (hwmon / 'hwmon1' / 'temp1_input').write_text('26500\n')
        (hwmon / 'hwmon1' / 'temp2_input').write_text('127000\n')
        (hwmon / 'hwmon1' / 'temp2_fault').write_text('1\n')
        (hwmon / 'hwmon1' / 'temp4_input').write_text('42500\n')
        (hwmon / 'hwmon1' / 'fan1_input').write_text('1950\n')

        netdir = self.tmp / 'net'
        (netdir / 'eth1').mkdir(parents=True)
        (netdir / 'eth1' / 'speed').write_text('5000\n')
        (netdir / 'eth1' / 'mtu').write_text('9216\n')

        memf = self.tmp / 'meminfo'
        memf.write_text('MemTotal: 1984512 kB\nMemAvailable: 757760 kB\n')
        boardf = self.tmp / 'board'
        boardf.write_bytes(b'w1700k\x00')
        upf = self.tmp / 'uptime'
        upf.write_text('3642.50 12000.00\n')
        workdir = self.tmp / 'work'
        workdir.mkdir()

        ota_state = self.tmp / 'ota-pending'
        ota_state.write_text('1\n')
        ota_confirmed = self.tmp / 'ota-confirmed'
        ota_log = self.tmp / 'ota.log'
        ota_log.write_text('')
        ota_sc = self.tmp / 'system-update'
        ota_sc.write_text(
            '#!/bin/sh\n'
            f'echo "$*" >> "{ota_log}"\n'
            'case "$1" in\n'
            '  status-ro)\n'
            f'    if [ ! -e "{ota_confirmed}" ] && [ "$(cat "{ota_state}")" = "1" ]; then\n'
            '      printf "running=deadbeef\\nboot=installed\\nloader=applies\\ntried=deadbeef\\nconfirmed=0\\nota_pending=1\\n"\n'
            '    else\n'
            '      printf "running=deadbeef\\nboot=installed\\nloader=applies\\ntried=deadbeef\\nconfirmed=1\\nota_pending=0\\n"\n'
            '    fi ;;\n'
            '  confirm)\n'
            f'    echo 0 > "{ota_state}"\n'
            f'    : > "{ota_confirmed}"\n'
            '    echo "system-update: settled on root deadbeef" ;;\n'
            '  *) exit 2 ;;\n'
            'esac\n'
        )
        ota_sc.chmod(0o755)

        req = self._spawn_custom_hub([
            '--hwmon-dir', str(hwmon),
            '--meminfo-file', str(memf),
            '--work-dir', str(workdir),
            '--net-dir', str(netdir),
            '--net-iface', 'eth1',
            '--board-file', str(boardf),
            '--uptime-file', str(upf),
            '--ota-script', str(ota_sc),
            '--ota-confirmed-file', str(ota_confirmed),
            '--durable-lock', str(self.tmp / 'no-lock'),
            '--ota-poll-ms', '200',
        ])

        # Wait briefly for async startup system-update status-ro probe to complete
        sys_obj = None
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            code, raw = req('GET', '/api/services')
            self.assertEqual(code, 200)
            sys_obj = json.loads(raw)['system']
            if sys_obj['ota_pending']:
                break
            time.sleep(0.05)

        self.assertIsInstance(sys_obj, dict)
        self.assertAlmostEqual(sys_obj['temp_c'], 42.5, places=1)
        self.assertEqual(sys_obj['fan_rpm'], 1950)
        self.assertEqual(sys_obj['mem_avail_mb'], 740)
        self.assertIsInstance(sys_obj['work_free_mb'], int)
        self.assertGreaterEqual(sys_obj['work_free_mb'], 0)
        self.assertEqual(sys_obj['eth1_mbps'], 5000)
        self.assertEqual(sys_obj['eth1_mtu'], 9216)
        self.assertEqual(sys_obj['board'], 'w1700k')
        self.assertEqual(sys_obj['uptime_s'], 3642)
        self.assertTrue(sys_obj['ota_pending'])

        # Verify SPA includes zero-CDN health strip & OTA confirm banner
        code, html = req('GET', '/')
        self.assertEqual(code, 200)
        for token in (b'id="health-strip"', b'id="hub-therm"', b'id="hub-net"',
                      b'id="hub-mem"', b'id="hub-work"', b'id="hub-sysinfo"',
                      b'id="ota-banner"', b'id="btn-ota-confirm"', b'/api/ota/confirm'):
            self.assertIn(token, html)
        self.assertNotIn(b'cdn.', html)
        self.assertNotIn(b'https://', html)

        # Disallowed action for service=ota is rejected with 400
        code, _ = req('POST', '/api/action', json.dumps({'service': 'ota', 'action': 'cancel'}).encode())
        self.assertEqual(code, 400)

        # POST /api/ota/confirm settles the pending OTA and clears ota_pending
        code, raw = req('POST', '/api/ota/confirm')
        self.assertEqual(code, 200, raw)
        resp = json.loads(raw)
        self.assertTrue(resp['ok'])
        self.assertEqual((resp['service'], resp['action'], resp['exit_code']), ('ota', 'confirm', 0))
        self.assertIn('settled on root deadbeef', resp['output'])

        code, raw = req('GET', '/api/services')
        self.assertEqual(code, 200)
        self.assertFalse(json.loads(raw)['system']['ota_pending'])

        # Verify hubd strictly uses read-only status-ro (NEVER status)
        calls_log = ota_log.read_text().splitlines()
        self.assertIn('status-ro', calls_log)
        self.assertNotIn('status', calls_log)
        self.assertTrue(ota_confirmed.exists())

        # Repeating confirm when ota_pending == False is guarded with 409 Conflict
        confirm_calls_before = calls_log.count('confirm')
        code, raw = req('POST', '/api/ota/confirm')
        self.assertEqual(code, 409, raw)
        self.assertFalse(json.loads(raw)['ok'])
        code2, raw2 = req('POST', '/api/action', json.dumps({'service': 'ota', 'action': 'confirm'}).encode())
        self.assertEqual(code2, 409, raw2)
        self.assertEqual(ota_log.read_text().splitlines().count('confirm'), confirm_calls_before)

    def test_hardware_health_absent_sensors_stalled_fan_and_async_ota(self):
        # 1) All sensors & OTA script absent -> graceful null / false
        req_absent = self._spawn_custom_hub([
            '--hwmon-dir', str(self.tmp / 'missing-hwmon'),
            '--meminfo-file', str(self.tmp / 'missing-mem'),
            '--work-dir', str(self.tmp / 'missing-work'),
            '--net-dir', str(self.tmp / 'missing-net'),
            '--board-file', str(self.tmp / 'missing-board'),
            '--uptime-file', str(self.tmp / 'missing-uptime'),
            '--ota-script', str(self.tmp / 'missing-ota'),
        ])
        code, raw = req_absent('GET', '/api/services')
        self.assertEqual(code, 200)
        sys_obj = json.loads(raw)['system']
        for k in ('temp_c', 'fan_rpm', 'mem_avail_mb', 'work_free_mb',
                  'eth1_mbps', 'eth1_mtu', 'board', 'uptime_s'):
            self.assertIsNone(sys_obj[k], k)
        self.assertFalse(sys_obj['ota_pending'])
        code, _ = req_absent('POST', '/api/ota/confirm')
        self.assertEqual(code, 400)

        # 2) Stalled fan (0 RPM != None), sanitized XSS board, slow async OTA probe non-blocking,
        #    and confirm via POST /api/action {service: "ota", action: "confirm"}
        hwmon = self.tmp / 'hwmon-stall'
        (hwmon / 'hwmon0').mkdir(parents=True)
        (hwmon / 'hwmon0' / 'name').write_text('nct7802\n')
        (hwmon / 'hwmon0' / 'temp1_input').write_text('86200\n')
        (hwmon / 'hwmon0' / 'fan1_input').write_text('0\n')
        bad_board = self.tmp / 'bad-board'
        bad_board.write_text('<script>alert(1)</script>\n')
        slow_ota = self.tmp / 'slow-system-update'
        slow_state = self.tmp / 'slow-ota-pending'
        slow_confirmed = self.tmp / 'slow-ota-confirmed'
        slow_state.write_text('1\n')
        slow_ota.write_text(
            '#!/bin/sh\n'
            'case "$1" in\n'
            '  status-ro)\n'
            '    sleep 0.4\n'
            f'    if [ ! -e "{slow_confirmed}" ] && [ "$(cat "{slow_state}")" = "1" ]; then\n'
            '      printf "running=cafebabe\\ntried=cafebabe\\nconfirmed=0\\nota_pending=1\\n"\n'
            '    else\n'
            '      printf "running=cafebabe\\ntried=cafebabe\\nconfirmed=1\\nota_pending=0\\n"\n'
            '    fi ;;\n'
            '  confirm)\n'
            f'    echo 0 > "{slow_state}"\n'
            '    echo "confirmed via action" ;;\n'
            '  *) exit 2 ;;\n'
            'esac\n'
        )
        slow_ota.chmod(0o755)

        req2 = self._spawn_custom_hub([
            '--hwmon-dir', str(hwmon),
            '--board-file', str(bad_board),
            '--ota-script', str(slow_ota),
            '--ota-confirmed-file', str(slow_confirmed),
            '--durable-lock', str(self.tmp / 'no-lock-2'),
            '--ota-poll-ms', '5000',
        ])
        # Immediately while slow `system-update status-ro` is sleeping 0.4s, GET /api/services MUST NOT block
        t0 = time.monotonic()
        code, raw = req2('GET', '/api/services')
        dt = time.monotonic() - t0
        self.assertEqual(code, 200)
        self.assertLess(dt, 0.25, 'GET /api/services must not block on slow system-update status probe')
        sys2 = json.loads(raw)['system']
        self.assertAlmostEqual(sys2['temp_c'], 86.2, places=1)
        self.assertEqual(sys2['fan_rpm'], 0)
        self.assertIsNone(sys2['board'])

        # Wait for async OTA probe to finish -> ota_pending becomes True
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            _, raw = req2('GET', '/api/services')
            if json.loads(raw)['system']['ota_pending']:
                break
            time.sleep(0.05)
        self.assertTrue(json.loads(raw)['system']['ota_pending'])

        # Confirm via /api/action
        code, raw = req2('POST', '/api/action', json.dumps({'service': 'ota', 'action': 'confirm'}).encode())
        self.assertEqual(code, 200, raw)
        resp = json.loads(raw)
        self.assertTrue(resp['ok'])
        self.assertIn('confirmed via action', resp['output'])
        _, raw = req2('GET', '/api/services')
        self.assertFalse(json.loads(raw)['system']['ota_pending'])

    def test_reverse_proxy_http_sse_mjpeg_and_ssrf_hardening(self):
        # Local mock upstream SPA server supporting HTML, JSON GET/POST, streaming SSE, and MJPEG
        seen = []
        sse_closed = threading.Event()
        stop_up = threading.Event()
        up_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        up_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        up_srv.bind(('127.0.0.1', 0))
        up_port = up_srv.getsockname()[1]
        up_srv.listen(8)
        up_srv.settimeout(0.1)

        def handle_up(conn):
            try:
                conn.settimeout(2.0)
                data = b''
                while b'\r\n\r\n' not in data and len(data) < 8192:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                hdr, _, rest = data.partition(b'\r\n\r\n')
                lines = hdr.decode('utf-8', 'replace').split('\r\n')
                method, target, _ = lines[0].split(' ', 2)
                clen = 0
                for ln in lines[1:]:
                    if ln.lower().startswith('content-length:'):
                        clen = int(ln.split(':', 1)[1].strip())
                while len(rest) < clen:
                    chunk = conn.recv(clen - len(rest))
                    if not chunk:
                        break
                    rest += chunk
                seen.append((method, target, rest.decode('utf-8', 'replace')))
                if target == '/':
                    body = b'<html><body>mock-spectrum</body></html>'
                    conn.sendall(
                        f'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode()
                        + body
                    )
                elif target.startswith('/api/status'):
                    body = json.dumps({'ok': True, 'target': target}).encode()
                    conn.sendall(
                        f'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode()
                        + body
                    )
                elif method == 'POST' and target == '/api/control':
                    body = json.dumps({'ok': True, 'echo': json.loads(rest.decode())}).encode()
                    conn.sendall(
                        f'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode()
                        + body
                    )
                elif target.startswith('/events'):
                    conn.sendall(
                        b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n'
                    )
                    for seq in range(1, 20):
                        try:
                            conn.sendall(f'data: {{"seq":{seq}}}\n\n'.encode())
                        except OSError:
                            break
                        time.sleep(0.05)
                    sse_closed.set()
                elif target.startswith('/api/video/mjpg'):
                    conn.sendall(
                        b'HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=frame\r\nConnection: close\r\n\r\n'
                    )
                    for idx in range(2):
                        frame = b'\xff\xd8FRAME' + str(idx).encode() + b'\xff\xd9'
                        conn.sendall(
                            b'--frame\r\nContent-Type: image/jpeg\r\nContent-Length: '
                            + str(len(frame)).encode() + b'\r\n\r\n' + frame + b'\r\n'
                        )
                        time.sleep(0.02)
                else:
                    conn.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            finally:
                conn.close()

        def serve_up():
            while not stop_up.is_set():
                try:
                    c, _ = up_srv.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=handle_up, args=(c,), daemon=True).start()

        up_thread = threading.Thread(target=serve_up, daemon=True)
        up_thread.start()
        self.addCleanup(lambda: (stop_up.set(), up_thread.join(timeout=2), up_srv.close()))

        # Find a guaranteed closed port for 502 test
        closed_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed_s.bind(('127.0.0.1', 0))
        closed_port = closed_s.getsockname()[1]
        closed_s.close()

        pf = self.tmp / 'proxy-port'
        p = subprocess.Popen(
            [
                str(HUB_BIN), '--listen', '127.0.0.1', '--port', '0',
                '--state', str(self.tmp / 'proxy-state.json'),
                '--status', str(self.tmp / 'proxy-status.json'),
                '--port-file', str(pf),
                '--spectrum-port', str(up_port),
                '--elrs-port', str(closed_port),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.monotonic() + 5.0
        hub_port = 0
        while time.monotonic() < deadline:
            if pf.is_file() and pf.read_text().strip().isdigit():
                hub_port = int(pf.read_text().strip())
                if hub_port > 0:
                    break
            time.sleep(0.02)
        self.assertGreater(hub_port, 0)
        self.addCleanup(lambda: (p.terminate(), p.wait(timeout=5), p.stdout.close(), p.stderr.close()))

        def req(method, path, payload=None):
            c = http.client.HTTPConnection('127.0.0.1', hub_port, timeout=5)
            try:
                hdrs = {'Content-Type': 'application/json'} if payload is not None else {}
                c.request(method, path, body=payload, headers=hdrs)
                r = c.getresponse()
                return r.status, dict(r.getheaders()), r.read()
            finally:
                c.close()

        # 1) Trailing-slash redirect /svc/spectrum -> /svc/spectrum/
        code, hdrs, _ = req('GET', '/svc/spectrum')
        self.assertEqual(code, 302)
        self.assertEqual(hdrs.get('Location'), '/svc/spectrum/')

        # 2) GET HTML + GET JSON with query string + POST JSON body
        code, _, body = req('GET', '/svc/spectrum/')
        self.assertEqual(code, 200)
        self.assertIn(b'mock-spectrum', body)

        code, _, body = req('GET', '/svc/spectrum/api/status?fmt=compact')
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body), {'ok': True, 'target': '/api/status?fmt=compact'})

        code, _, body = req('POST', '/svc/spectrum/api/control', json.dumps({'perf': 5}).encode())
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body), {'ok': True, 'echo': {'perf': 5}})

        # 3) Streaming SSE arrives incrementally while Hub stays non-blocking for other clients,
        #    and extra bytes sent by a client on an open SSE stream are drained without CPU spin
        stat_path = Path(f'/proc/{p.pid}/stat')

        def cpu_ticks():
            parts = stat_path.read_text().rsplit(')', 1)[1].split()
            return int(parts[11]) + int(parts[12])

        with socket.create_connection(('127.0.0.1', hub_port), timeout=5) as sse_sock:
            sse_sock.sendall(b'GET /svc/spectrum/events?fmt=b64 HTTP/1.1\r\nHost: localhost\r\n\r\n')
            buf = b''
            while b'"seq":1' not in buf:
                chunk = sse_sock.recv(4096)
                self.assertTrue(chunk, 'unexpected EOF before first SSE event')
                buf += chunk
            self.assertIn(b'text/event-stream', buf)
            # Send unexpected extra bytes on the open proxied SSE socket (regression for MSG_PEEK POLLIN spin)
            ticks0 = cpu_ticks() if stat_path.is_file() else 0
            sse_sock.sendall(b'EXTRA_CLIENT_BYTES\r\n')
            while b'"seq":2' not in buf:
                chunk = sse_sock.recv(4096)
                self.assertTrue(chunk, 'unexpected EOF after extra client bytes')
                buf += chunk
            time.sleep(0.25)
            if stat_path.is_file():
                self.assertLess(cpu_ticks() - ticks0, 10, 'hubd busy-spun on unread proxied client bytes')
            # While SSE stream is open, GET /api/services responds immediately
            t0 = time.monotonic()
            c_hub, _, _ = req('GET', '/api/services')
            self.assertEqual(c_hub, 200)
            self.assertLess(time.monotonic() - t0, 0.25)
        self.assertTrue(sse_closed.wait(timeout=3.0), 'closing proxied SSE client must close upstream socket')

        # 4) Streaming MJPEG frames pass through cleanly
        code, hdrs, body = req('GET', '/svc/spectrum/api/video/mjpg?addr=1')
        self.assertEqual(code, 200)
        self.assertIn('multipart/x-mixed-replace', hdrs.get('Content-Type', ''))
        self.assertIn(b'FRAME0', body)
        self.assertIn(b'FRAME1', body)

        # 5) SSRF, non-HTTP service, path-traversal, and stopped-upstream hardening
        for bad_method, bad_path, expected in [
            ('GET', '/svc/unknown/', 404),
            ('GET', '/svc/sniffer/', 404),
            ('GET', '/svc/sdr/', 404),
            ('GET', '/svc/tx/', 404),
            ('GET', '/svc/127.0.0.1:22/', 404),
            ('GET', '/svc/spectrum/../etc/passwd', 400),
            ('GET', '/svc/spectrum/%2e%2e/secret', 400),
            ('GET', '/svc/spectrum/%2f/secret', 400),
            ('CONNECT', '/svc/spectrum/', 405),
            ('GET', '/svc/elrs/', 502),
        ]:
            with self.subTest(method=bad_method, path=bad_path):
                c_bad, _, _ = req(bad_method, bad_path)
                self.assertEqual(c_bad, expected)

    def test_runtime_config_drawer_whitelist_and_durable_persistence(self):
        conf_dir = self.tmp / 'etc-w1700k'
        conf_dir.mkdir()
        (conf_dir / 'sniffer.conf').write_text('SNIFFER_FRAMES=mgmt\nSNIFFER_TRIBAND=1\n')
        (conf_dir / 'network.conf').write_text('EXPORT_IF=eth1\nEXPORT_ADDRESS=10.77.0.1/24\n')

        run_sniffer = self.tmp / 'cfg-run-sniffer'
        run_sniffer.mkdir()
        durable_dir = self.tmp / 'durable-overrides'
        durable_run = self.tmp / 'mock-durable-run'
        durable_run.write_text('#!/bin/sh\nexec "$@"\n')
        durable_run.chmod(0o755)
        ovr_wrap = self.tmp / 'w1700k-overrides-wrap'
        real_ovr = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-overrides'
        ovr_wrap.write_text(
            '#!/bin/sh\n'
            f'export W1700K_OVERRIDES_DURABLE_RUN="{durable_run}"\n'
            f'export W1700K_OVERRIDES_DIR="{durable_dir}"\n'
            f'export W1700K_RUN_ROOT="{self.tmp / "restored-run"}"\n'
            f'exec sh "{real_ovr}" "$@"\n'
        )
        ovr_wrap.chmod(0o755)
        dlock = self.tmp / 'durable.lock'

        req = self._spawn_custom_hub([
            '--conf-dir', str(conf_dir),
            '--sniffer-run', str(run_sniffer),
            '--overrides-script', str(ovr_wrap),
            '--durable-lock', str(dlock),
            '--ota-script', str(self.tmp / 'no-ota'),
        ])

        # GET /api/config/sniffer returns schema + defaults
        code, raw = req('GET', '/api/config/sniffer')
        self.assertEqual(code, 200, raw)
        cfg = json.loads(raw)
        self.assertTrue(cfg['ok'])
        self.assertFalse(cfg['has_override'])
        self.assertTrue(cfg['durable_available'])
        fields = {f['key']: f for f in cfg['fields']}
        self.assertEqual(fields['SNIFFER_FRAMES']['value'], 'mgmt')
        self.assertEqual(fields['SNIFFER_TRIBAND']['value'], '1')

        # POST /api/config/sniffer writes validated override.conf
        code, raw = req('POST', '/api/config/sniffer', json.dumps({
            'values': {'SNIFFER_FRAMES': 'all', 'SNIFFER_TRIBAND': '0', 'SNIFFER_GAIN': '2,9'},
        }).encode())
        self.assertEqual(code, 200, raw)
        resp = json.loads(raw)
        self.assertEqual((resp['ok'], resp['written'], resp['has_override']), (True, 3, True))
        ov_text = (run_sniffer / 'override.conf').read_text()
        self.assertIn('SNIFFER_FRAMES=all\n', ov_text)
        self.assertIn('SNIFFER_TRIBAND=0\n', ov_text)
        self.assertIn('SNIFFER_GAIN=2,9\n', ov_text)

        # Wrapper script w1700k-sniffer honors override.conf cleanly
        senv = dict(
            os.environ,
            W1700K_SNIFFER_CONF=str(conf_dir / 'sniffer.conf'),
            W1700K_NETWORK_CONF=str(conf_dir / 'network.conf'),
            W1700K_SNIFFER_RUN=str(run_sniffer),
            W1700K_GPS='/bin/false',
        )
        sres = subprocess.run(
            ['sh', str(ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-sniffer'), 'args'],
            capture_output=True, text=True, env=senv,
        )
        self.assertEqual(sres.returncode, 0, sres.stderr)
        sargs = sres.stdout.splitlines()
        self.assertEqual(sargs[sargs.index('--frames') + 1], 'all')
        self.assertEqual(sargs[sargs.index('--gain') + 1], '2,9')
        self.assertNotIn('--triband', sargs)

        # Injection & disallowed keys rejected with 400 without corrupting override.conf
        for bad in [
            {'values': {'SNIFFER_EXTRA': '--bad'}},
            {'values': {'SNIFFER_PORT': '1234'}},
            {'values': {'SNIFFER_FRAMES': 'all; id'}},
            {'values': {'SNIFFER_FRAMES': 'all\nEVIL=1'}},
            {'values': {'SNIFFER_GAIN': '$(id)'}},
        ]:
            with self.subTest(bad=bad):
                c_bad, _ = req('POST', '/api/config/sniffer', json.dumps(bad).encode())
                self.assertEqual(c_bad, 400)
        self.assertEqual((run_sniffer / 'override.conf').read_text(), ov_text)

        # Durable lock guard -> 409 Conflict
        dlock.mkdir()
        code, _ = req('POST', '/api/config/sniffer/durable', json.dumps({'action': 'save'}).encode())
        self.assertEqual(code, 409)
        dlock.rmdir()

        # Opt-in Save to /durable succeeds & restore brings override.conf back into fresh /run tree
        code, raw = req('POST', '/api/config/sniffer/durable', json.dumps({'action': 'save'}).encode())
        self.assertEqual(code, 200, raw)
        self.assertTrue(json.loads(raw)['ok'])
        self.assertTrue((durable_dir / 'sniffer.conf').is_file())
        restored_root = self.tmp / 'restored-run'
        restored_root.mkdir()
        rres = subprocess.run([str(ovr_wrap), 'restore'], capture_output=True, text=True)
        self.assertEqual(rres.returncode, 0, rres.stderr)
        self.assertEqual((restored_root / 'w1700k-sniffer/override.conf').read_text(), ov_text)

        # Reset overrides unlinks override.conf; saving without override returns 400; clear removes durable file
        code, raw = req('POST', '/api/config/sniffer', json.dumps({'values': {}}).encode())
        self.assertEqual(code, 200, raw)
        self.assertFalse((run_sniffer / 'override.conf').exists())
        code, _ = req('POST', '/api/config/sniffer/durable', json.dumps({'action': 'save'}).encode())
        self.assertEqual(code, 400)
        code, raw = req('POST', '/api/config/sniffer/durable', json.dumps({'action': 'clear'}).encode())
        self.assertEqual(code, 200, raw)
        self.assertFalse((durable_dir / 'sniffer.conf').exists())

        # Hub SPA contains Configure drawer and single-origin /svc/ link helper
        code, html = req('GET', '/')
        self.assertEqual(code, 200)
        for token in (b'id="cfg-modal"', b'/api/config/', b"'/svc/'", b'Save to /durable'):
            self.assertIn(token, html)

    def test_all_network_interfaces_device_status_and_sdr_ui_packing_req(self):
        netdir = self.tmp / 'all-nics'

        def mk_if(name, mtu=None, state=None, carrier=None, speed=None, duplex=None, mac=None):
            d = netdir / name
            d.mkdir(parents=True, exist_ok=True)
            if mtu is not None:
                (d / 'mtu').write_text(f'{mtu}\n')
            if state is not None:
                (d / 'operstate').write_text(f'{state}\n')
            if carrier is not None:
                (d / 'carrier').write_text(f'{carrier}\n')
            if speed is not None:
                (d / 'speed').write_text(f'{speed}\n')
            if duplex is not None:
                (d / 'duplex').write_text(f'{duplex}\n')
            if mac is not None:
                (d / 'address').write_text(f'{mac}\n')

        mk_if('eth0', mtu=1500, state='up', carrier=1, speed=10000, duplex='full', mac='aa:bb:cc:dd:ee:00')
        mk_if('eth1', mtu=9216, state='up', carrier=1, speed=2500, duplex='full', mac='aa:bb:cc:dd:ee:01')
        mk_if('eth2', mtu=1500, state='down', carrier=0, speed=-1, duplex='unknown', mac='aa:bb:cc:dd:ee:02')
        mk_if('lan3', mtu=1500, state='up', carrier=1, speed=1000, duplex='full', mac='aa:bb:cc:dd:ee:03')
        mk_if('lan4', mtu=1500, state='down', carrier=0, speed=1000, duplex='full', mac='aa:bb:cc:dd:ee:04')
        mk_if('lo', mtu=65536, state='unknown', carrier=1)
        mk_if('nomtu', state='up', carrier=1, speed=1000)

        req = self._spawn_custom_hub([
            '--net-dir', str(netdir),
            '--net-iface', 'eth1',
            '--ota-script', str(self.tmp / 'no-ota-nics'),
        ])
        code, raw = req('GET', '/api/services')
        self.assertEqual(code, 200)
        text = raw.decode('utf-8')
        # Zero private data: MACs from /sys/class/net/<if>/address must NEVER be read or emitted
        for mac in ('aa:bb:cc:dd:ee:00', 'aa:bb:cc:dd:ee:01', 'aa:bb:cc:dd:ee:02',
                    'aa:bb:cc:dd:ee:03', 'aa:bb:cc:dd:ee:04'):
            self.assertNotIn(mac, text)

        sys_obj = json.loads(text)['system']
        # Backward-compatible eth1 fields remain intact
        self.assertEqual(sys_obj['eth1_mbps'], 2500)
        self.assertEqual(sys_obj['eth1_mtu'], 9216)

        ifaces = sys_obj['interfaces']
        self.assertEqual([i['name'] for i in ifaces], ['eth1', 'eth2', 'lan3', 'lan4', 'eth0'])
        by_name = {i['name']: i for i in ifaces}
        self.assertEqual(by_name['eth1'], {
            'name': 'eth1', 'state': 'up', 'carrier': 1, 'speed_mbps': 2500,
            'duplex': 'full', 'mtu': 9216, 'ipv4': None, 'internal': False,
        })
        self.assertEqual(by_name['eth2'], {
            'name': 'eth2', 'state': 'down', 'carrier': 0, 'speed_mbps': 0,
            'duplex': None, 'mtu': 1500, 'ipv4': None, 'internal': False,
        })
        self.assertEqual(by_name['lan3'], {
            'name': 'lan3', 'state': 'up', 'carrier': 1, 'speed_mbps': 1000,
            'duplex': 'full', 'mtu': 1500, 'ipv4': None, 'internal': False,
        })
        self.assertEqual(by_name['lan4'], {
            'name': 'lan4', 'state': 'down', 'carrier': 0, 'speed_mbps': 0,
            'duplex': None, 'mtu': 1500, 'ipv4': None, 'internal': False,
        })
        self.assertEqual(by_name['eth0'], {
            'name': 'eth0', 'state': 'up', 'carrier': 1, 'speed_mbps': 10000,
            'duplex': 'full', 'mtu': 1500, 'ipv4': None, 'role': 'dsa', 'internal': True,
        })

        # Verify SPA renders all interfaces via DOM APIs (no innerHTML in renderInterfaces) and
        # syncs sdrForm.packing ONLY from s.status.packing_req (never from resolved s.status.packing)
        code, html = req('GET', '/')
        self.assertEqual(code, 200)
        html_txt = html.decode('utf-8')
        self.assertIn('function renderInterfaces(', html_txt)
        self.assertIn("tag.textContent = 'DSA'", html_txt)
        self.assertIn('data-sdr-field="link_mbps"', html_txt)
        self.assertIn('s.status.packing_req', html_txt)
        self.assertIn(r"/^\d+$/.test(lm)", html_txt)
        self.assertNotIn('out.link_mbps = 0;', html_txt)
        self.assertNotIn('sdrForm.packing = String(s.status.packing)', html_txt)
        self.assertNotIn('cdn.', html_txt)
        self.assertNotIn('https://', html_txt)


class HubUnitAndSourceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-hub-unit-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_source_hygiene_and_cli_validation(self):
        for path in sorted(HUB_SRC.glob('*.c')):
            text = path.read_text()
            self.assertNotRegex(text, r'\+=\s*snprintf\s*\(', path.name)
            self.assertNotRegex(text, r'\bsystem\s*\(', path.name)
            self.assertNotRegex(text, r'\bpopen\s*\(', path.name)

        if HUB_BIN.is_file():
            for bad in [['--listen', 'not-an-ip'], ['--port', '70000'], ['--unknown', '1'],
                        ['--net-iface', '../etc'], ['--ota-poll-ms', '5']]:
                res = run_hub_cli(*bad)
                self.assertEqual(res.returncode, 2, bad)

    @unittest.skipUnless(shutil.which('gcc'), 'needs gcc')
    def test_c_health_unit_checks(self):
        out_bin = self.tmp / 'health_check'
        compile_res = subprocess.run(
            [
                'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-Wstack-usage=16384',
                str(ROOT / 'services/hub/tests/health_check.c'),
                str(HUB_SRC / 'health.c'),
                '-o', str(out_bin), '-lm',
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(compile_res.returncode, 0, compile_res.stderr)
        run_res = subprocess.run([str(out_bin)], capture_output=True, text=True, timeout=10)
        self.assertEqual(run_res.returncode, 0, run_res.stderr)
        self.assertIn('all tests passed', run_res.stdout)

    @unittest.skipUnless(shutil.which('gcc'), 'needs gcc')
    def test_c_sdr_stream_unit_checks(self):
        out_bin = self.tmp / 'sdr_stream_check'
        compile_res = subprocess.run(
            [
                'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-Wstack-usage=16384',
                f'-I{ROOT / "include"}', f'-I{ROOT / "include/uapi"}',
                f'-I{ROOT / "firmware"}', f'-I{ROOT / "services/common/src"}',
                str(ROOT / 'services/hub/tests/sdr_stream_check.c'),
                str(ROOT / 'services/common/src/radio.c'),
                '-o', str(out_bin), '-lm',
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(compile_res.returncode, 0, compile_res.stderr)
        run_res = subprocess.run([str(out_bin)], capture_output=True, text=True, timeout=10)
        self.assertEqual(run_res.returncode, 0, run_res.stderr)
        self.assertIn('all tests passed', run_res.stdout)

    @unittest.skipUnless(shutil.which('gcc'), 'needs gcc')
    def test_c_config_unit_checks(self):
        out_bin = self.tmp / 'config_check'
        compile_res = subprocess.run(
            [
                'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-Wstack-usage=16384',
                str(ROOT / 'services/hub/tests/config_check.c'),
                str(HUB_SRC / 'config.c'),
                '-o', str(out_bin),
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(compile_res.returncode, 0, compile_res.stderr)
        run_res = subprocess.run([str(out_bin)], capture_output=True, text=True, timeout=10)
        self.assertEqual(run_res.returncode, 0, run_res.stderr)
        self.assertIn('all tests passed', run_res.stdout)

    @unittest.skipUnless(shutil.which('gcc'), 'needs gcc')
    def test_c_logs_unit_checks(self):
        out_bin = self.tmp / 'logs_check'
        compile_res = subprocess.run(
            [
                'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-Wstack-usage=16384',
                str(ROOT / 'services/hub/tests/logs_check.c'),
                str(HUB_SRC / 'logs.c'),
                str(HUB_SRC / 'diag.c'),
                str(HUB_SRC / 'health.c'),
                '-o', str(out_bin),
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(compile_res.returncode, 0, compile_res.stderr)
        run_res = subprocess.run([str(out_bin)], capture_output=True, text=True, timeout=10)
        self.assertEqual(run_res.returncode, 0, run_res.stderr)
        self.assertIn('ALL TESTS PASSED', run_res.stdout)

    @unittest.skipUnless(SDRD_BIN.is_file(), f'build {SDRD_BIN} first (uv run services/hub/build.py host)')
    def test_sdrd_dry_run_packing_and_argv(self):
        sys.path.insert(0, str(ROOT / 'host'))
        from w1700k.controller import packing_for

        netdir = self.tmp / 'sdr-net'

        def mk_if(name, mtu=9216, state='up', carrier=1, speed=10000):
            d = netdir / name
            d.mkdir(parents=True, exist_ok=True)
            if mtu is not None:
                (d / 'mtu').write_text(f'{mtu}\n')
            if state is not None:
                (d / 'operstate').write_text(f'{state}\n')
            if carrier is not None:
                (d / 'carrier').write_text(f'{carrier}\n')
            if speed is not None:
                (d / 'speed').write_text(f'{speed}\n')

        mk_if('eth10g', mtu=9216, state='up', carrier=1, speed=10000)
        mk_if('eth5g', mtu=9216, state='up', carrier=1, speed=5000)
        mk_if('eth2g5', mtu=9216, state='up', carrier=1, speed=2500)
        mk_if('eth1g', mtu=9216, state='up', carrier=1, speed=1000)
        mk_if('ethdown_car', mtu=9216, state='up', carrier=0, speed=10000)
        mk_if('ethdown_st', mtu=9216, state='down', carrier=1, speed=-1)
        mk_if('ethdormant', mtu=9216, state='dormant', carrier=1, speed=-1)
        mk_if('ethunk', mtu=9216, state='up', carrier=1, speed=-1)
        mk_if('eth1500_2g5', mtu=1500, state='up', carrier=1, speed=2500)
        mk_if('eth1500_1250', mtu=1500, state='up', carrier=1, speed=1250)
        mk_if('eth4000_2g5', mtu=4000, state='up', carrier=1, speed=2500)

        # (a) 2.5 Gbps + 160 Msps + auto -> '14' (7-bit reduced, 14 b/sample) + --send --format 14 --datagram 9188
        res25 = run_sdrd_cli('--net-dir', str(netdir), '--iface', 'eth2g5',
                             '--band', '1', '--rate', '160', '--packing', 'auto', '--dry-run')
        self.assertEqual(res25.returncode, 0, res25.stderr)
        d25 = json.loads(res25.stdout)
        self.assertEqual(d25['packing'], '14')
        self.assertEqual(d25['packing'], packing_for(160_000_000, 2500))
        self.assertEqual(d25['packing_req'], 'auto')
        self.assertIsNone(d25['packing_manual'])
        self.assertEqual((d25['link_mbps'], d25['mtu'], d25['piece'], d25['transport']), (2500, 9216, 0, 'send'))
        self.assertIn('--send', d25['argv'])
        self.assertEqual(d25['argv'][d25['argv'].index('--format') + 1], '14')
        self.assertEqual(d25['argv'][d25['argv'].index('--datagram') + 1], '9188')

        # (b) 10 Gbps port + --link-mbps 2500 + 160 Msps + auto -> clamped to 2500 -> '14'
        res_cap = run_sdrd_cli('--net-dir', str(netdir), '--iface', 'eth10g', '--link-mbps', '2500',
                               '--band', '1', '--rate', '160', '--packing', 'auto', '--dry-run')
        self.assertEqual(res_cap.returncode, 0, res_cap.stderr)
        d_cap = json.loads(res_cap.stdout)
        self.assertEqual((d_cap['packing'], d_cap['link_mbps'], d_cap['link_mbps_cap']), ('14', 2500, 2500))
        self.assertEqual(d_cap['argv'][d_cap['argv'].index('--format') + 1], '14')

        # 1 Gbps port + --link-mbps 2500 -> stays capped at lower negotiated speed (1000 Mbps)
        res_min = run_sdrd_cli('--net-dir', str(netdir), '--iface', 'eth1g', '--link-mbps', '2500',
                               '--band', '1', '--rate', '80', '--packing', 'auto', '--dry-run')
        self.assertEqual(res_min.returncode, 0, res_min.stderr)
        d_min = json.loads(res_min.stdout)
        self.assertEqual((d_min['link_mbps'], d_min['packing']), (1000, '8'))

        # (c) 10G + 160/320 -> raw/half; 5G + 160/320 -> full/split (matching upstream packing_for)
        for iface, rate, mbps, exp_pack, exp_tr in [
            ('eth10g', 160, 10000, 'raw', 'export'),
            ('eth10g', 320, 10000, 'half', 'export'),
            ('eth5g', 160, 5000, 'full', 'export'),
            ('eth5g', 320, 5000, 'split', 'split'),
            ('eth1g', 40, 1000, '16', 'send'),
            ('eth1g', 80, 1000, '8', 'send'),
        ]:
            with self.subTest(iface=iface, rate=rate):
                r = run_sdrd_cli('--net-dir', str(netdir), '--iface', iface,
                                 '--band', '1', '--rate', str(rate), '--dry-run')
                self.assertEqual(r.returncode, 0, r.stderr)
                dj = json.loads(r.stdout)
                self.assertEqual(dj['packing'], exp_pack)
                self.assertEqual(dj['packing'], packing_for(rate * 1_000_000, mbps))
                self.assertEqual(dj['transport'], exp_tr)

        # (d) 1 Gbps + 160 Msps -> cleanly refused (does not fit)
        r_1g160 = run_sdrd_cli('--net-dir', str(netdir), '--iface', 'eth1g', '--band', '1', '--rate', '160', '--dry-run')
        self.assertEqual(r_1g160.returncode, 1)
        self.assertIn('does not fit', r_1g160.stderr)

        # (e) Link down (carrier=0 / operstate=down / dormant) and unknown speed without --link-mbps
        #     MUST fail cleanly instead of silently assuming 10000 Mbps ('raw')!
        for down_if in ('ethdown_car', 'ethdown_st', 'ethdormant'):
            r_dn = run_sdrd_cli('--net-dir', str(netdir), '--iface', down_if, '--band', '1', '--rate', '160', '--dry-run')
            self.assertEqual(r_dn.returncode, 1, down_if)
            self.assertIn('link is down', r_dn.stderr)
        r_unk = run_sdrd_cli('--net-dir', str(netdir), '--iface', 'ethunk', '--band', '1', '--rate', '160', '--dry-run')
        self.assertEqual(r_unk.returncode, 1)
        self.assertIn('speed unknown', r_unk.stderr)
        r_unk_cap = run_sdrd_cli('--net-dir', str(netdir), '--iface', 'ethunk', '--link-mbps', '2500',
                                 '--band', '1', '--rate', '160', '--dry-run')
        self.assertEqual(r_unk_cap.returncode, 0, r_unk_cap.stderr)
        self.assertEqual(json.loads(r_unk_cap.stdout)['packing'], '14')
        r_missing = run_sdrd_cli('--net-dir', str(netdir), '--iface', 'nonexistent0', '--band', '1', '--rate', '160', '--dry-run')
        self.assertEqual(r_missing.returncode, 1)
        self.assertIn('not found', r_missing.stderr)

        # (f) MTU 1500 auto-piece (1456) fallback matches upstream packing_for(..., piece=1456)
        r_1500 = run_sdrd_cli('--net-dir', str(netdir), '--iface', 'eth1500_2g5',
                              '--band', '1', '--rate', '160', '--packing', 'auto', '--dry-run')
        self.assertEqual(r_1500.returncode, 0, r_1500.stderr)
        d1500 = json.loads(r_1500.stdout)
        self.assertEqual(d1500['piece'], 1456)
        self.assertEqual(d1500['packing'], packing_for(160_000_000, 2500, 1456))
        self.assertEqual(d1500['argv'][d1500['argv'].index('--piece') + 1], '1456')

        r_1500_14 = run_sdrd_cli('--net-dir', str(netdir), '--iface', 'eth1500_1250',
                                 '--band', '1', '--rate', '80', '--packing', 'auto', '--dry-run')
        self.assertEqual(r_1500_14.returncode, 0, r_1500_14.stderr)
        d1500_14 = json.loads(r_1500_14.stdout)
        self.assertEqual((d1500_14['piece'], d1500_14['packing']), (1456, '14'))
        self.assertEqual(d1500_14['argv'][d1500_14['argv'].index('--format') + 1], '14')

        # Non-jumbo MTU 4000 still fits whole-slice '14' (needs 3628) without fragmentation
        r_4000 = run_sdrd_cli('--net-dir', str(netdir), '--iface', 'eth4000_2g5',
                              '--band', '1', '--rate', '160', '--packing', 'auto', '--dry-run')
        self.assertEqual(r_4000.returncode, 0, r_4000.stderr)
        d4000 = json.loads(r_4000.stdout)
        self.assertEqual((d4000['piece'], d4000['packing']), (0, '14'))

        # (g) Explicit packing='14' sets packing_req='14' and packing_manual='14'
        res3 = run_sdrd_cli('--net-dir', str(netdir), '--iface', 'eth10g',
                            '--band', '0', '--rate', '160', '--packing', '14', '--dry-run')
        self.assertEqual(res3.returncode, 0, res3.stderr)
        d3 = json.loads(res3.stdout)
        self.assertEqual((d3['band'], d3['lo_hz'], d3['packing'], d3['packing_req'], d3['packing_manual'], d3['transport']),
                         (0, 2442000000, '14', '14', '14', 'send'))
        self.assertIn('--send', d3['argv'])
        self.assertIn('--format', d3['argv'])

        # Explicit --piece 1456 -> --send --piece 1456
        res4 = run_sdrd_cli('--net-dir', str(netdir), '--iface', 'eth10g',
                            '--band', '0', '--rate', '80', '--piece', '1456', '--dry-run')
        self.assertEqual(res4.returncode, 0, res4.stderr)
        d4 = json.loads(res4.stdout)
        self.assertEqual(d4['transport'], 'send')
        self.assertIn('--piece', d4['argv'])

        # Invalid band / rate / LO / iface (traversal, flag injection, lo) / link-mbps -> exit 2
        for bad in [['--band', '3'], ['--rate', '100'], ['--band', '0', '--lo', '5250e6'],
                    ['--iface', 'bad;if'], ['--iface', '..'], ['--iface', '.'],
                    ['--iface', '-x'], ['--iface', 'lo'], ['--iface', 'a..b'],
                    ['--link-mbps', '5'], ['--link-mbps', '-1']]:
            self.assertEqual(run_sdrd_cli(*bad, '--dry-run').returncode, 2, bad)

    def test_hub_and_sdr_script_args_and_config_isolation(self):
        net = self.tmp / 'network.conf'
        net.write_text('EXPORT_IF=eth1\nEXPORT_ADDRESS=10.77.0.1/24\n')
        hub_conf = self.tmp / 'hub.conf'
        hub_conf.write_text('HUB_PORT=8080\n')
        # Malformed sniffer.conf with unset var and clobbering attempt must NOT break w1700k-hub
        sniffer_conf = self.tmp / 'sniffer.conf'
        sniffer_conf.write_text('RUN=/evil\nSNIFFER_PORT=58012\n')
        elrs_conf = self.tmp / 'elrs.conf'
        elrs_conf.write_text('ELRS_PORT=58013\n')
        esb_conf = self.tmp / 'esb.conf'
        esb_conf.write_text('ESB_PORT=58014\nESB_HTTP_PORT=58015\n')
        esb_video_conf = self.tmp / 'esb-video.conf'
        esb_video_conf.write_text('ESB_VIDEO_PORT=58017\nESB_VIDEO_SOURCE=unix:///tmp/test-esb.sock\n')
        did_conf = self.tmp / 'droneid.conf'
        did_conf.write_text('DRONEID_PORT=58016\n')
        sdr_conf = self.tmp / 'sdr.conf'
        sdr_conf.write_text('SDR_PORT=7705\nSDR_BAND=2\nSDR_RATE=320\nSDR_DST_IP=10.77.0.25\n')

        env = dict(
            os.environ,
            W1700K_NETWORK_CONF=str(net),
            W1700K_HUB_CONF=str(hub_conf),
            W1700K_SNIFFER_CONF=str(sniffer_conf),
            W1700K_ELRS_CONF=str(elrs_conf),
            W1700K_ESB_CONF=str(esb_conf),
            W1700K_ESB_VIDEO_CONF=str(esb_video_conf),
            W1700K_ESB_VIDEO_RUN=str(self.tmp / 'run-esb-video'),
            W1700K_DRONEID_CONF=str(did_conf),
            W1700K_SDR_CONF=str(sdr_conf),
            W1700K_SDR_RUN=str(self.tmp / 'run-sdr'),
        )
        res = subprocess.run(['sh', str(HUB_SCRIPT), 'args'], capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        args = res.stdout.splitlines()
        for flag, expected in (
            ('--listen', '10.77.0.1'),
            ('--port', '8080'),
            ('--net-iface', 'eth1'),
            ('--sniffer-port', '58012'),
            ('--elrs-port', '58013'),
            ('--esb-pcap-port', '58014'),
            ('--esb-http-port', '58015'),
            ('--esb-video-port', '58017'),
            ('--droneid-port', '58016'),
            ('--sdr-port', '7705'),
        ):
            self.assertEqual(args[args.index(flag) + 1], expected, flag)
        self.assertNotIn('/evil/status.json', args, 'isolated conf_get must prevent namespace clobbering')

        if ESB_VIDEO_SCRIPT.is_file():
            vres = subprocess.run(['sh', str(ESB_VIDEO_SCRIPT), 'args'], capture_output=True, text=True, env=env)
            self.assertEqual(vres.returncode, 0, vres.stderr)
            vargs = vres.stdout.splitlines()
            self.assertEqual(vargs[vargs.index('-listen') + 1], '10.77.0.1:58017')
            self.assertEqual(vargs[vargs.index('-source') + 1], 'unix:///tmp/test-esb.sock')

            # Explicit empty ESB_PCAP_UNIX="" falls back to TCP rather than default /tmp/esb.sock
            esb_conf.write_text('ESB_PORT=58014\nESB_HTTP_PORT=58015\nESB_PCAP_UNIX=\n')
            esb_video_conf.write_text('ESB_VIDEO_PORT=58017\n')
            vres_tcp = subprocess.run(['sh', str(ESB_VIDEO_SCRIPT), 'args'], capture_output=True, text=True, env=env)
            self.assertEqual(vres_tcp.returncode, 0, vres_tcp.stderr)
            vargs_tcp = vres_tcp.stdout.splitlines()
            self.assertEqual(vargs_tcp[vargs_tcp.index('-source') + 1], '10.77.0.1:58014')

        main_src = (HUB_SRC / 'main.c').read_text()
        for w in args:
            if w.startswith('--'):
                self.assertIn(f'"{w}"', main_src, w)

        # w1700k-sdr args propagation, route-based egress lookup, SDR_IFACE & SDR_LINK_MBPS
        fake_ip = self.tmp / 'fake-ip'
        fake_ip.write_text('#!/bin/sh\necho "10.77.1.25 dev eth2 src 10.77.1.1 uid 0"\n')
        fake_ip.chmod(0o755)
        sdr_conf.write_text(
            'SDR_PORT=7705\nSDR_BAND=2\nSDR_RATE=320\nSDR_DST_IP=10.77.1.25\nSDR_LINK_MBPS=2500\n'
        )
        env_ip = dict(env, W1700K_IP_BIN=str(fake_ip))
        sres = subprocess.run(['sh', str(SDR_SCRIPT), 'args'], capture_output=True, text=True, env=env_ip)
        self.assertEqual(sres.returncode, 0, sres.stderr)
        sargs = sres.stdout.splitlines()
        self.assertEqual(sargs[sargs.index('--band') + 1], '2')
        self.assertEqual(sargs[sargs.index('--rate') + 1], '320')
        self.assertEqual(sargs[sargs.index('--port') + 1], '7705')
        self.assertEqual(sargs[sargs.index('--dst-ip') + 1], '10.77.1.25')
        self.assertEqual(sargs[sargs.index('--iface') + 1], 'eth2')
        self.assertEqual(sargs[sargs.index('--src-ip') + 1], '10.77.1.1')
        self.assertEqual(sargs[sargs.index('--link-mbps') + 1], '2500')

        # Explicit SDR_IFACE overrides ip route get
        sdr_conf.write_text('SDR_PORT=7705\nSDR_IFACE=lan3\nSDR_LINK_MBPS=0\n')
        sres2 = subprocess.run(['sh', str(SDR_SCRIPT), 'args'], capture_output=True, text=True, env=env_ip)
        self.assertEqual(sres2.returncode, 0, sres2.stderr)
        sargs2 = sres2.stdout.splitlines()
        self.assertEqual(sargs2[sargs2.index('--iface') + 1], 'lan3')
        self.assertNotIn('--link-mbps', sargs2)

        sdr_src = (HUB_SRC / 'sdr_stream.c').read_text()
        for w in sargs:
            if w.startswith('--'):
                self.assertIn(f'"{w}"', sdr_src, w)

    def test_platform_and_spa_integration(self):
        inittab = (ROOT / 'platform/rootfs/overlay/etc/inittab').read_text()
        self.assertIn('::respawn:/usr/sbin/w1700k-hub run', inittab)
        self.assertIn('::respawn:/usr/sbin/w1700k-sdr run', inittab)
        manifest = json.loads((ROOT / 'services/manifest.json').read_text())
        by_id = {s['id']: s for s in manifest['services']}
        self.assertEqual(by_id['hub']['unit_artifact'], 'services/hub/build/unit/w1700k-hubd')
        self.assertEqual(by_id['sdr']['unit_artifact'], 'services/hub/build/unit/w1700k-sdrd')
        if ESB_VIDEO_SCRIPT.is_file():
            self.assertIn('::respawn:/usr/sbin/w1700k-esb-video run', inittab)
            self.assertEqual(by_id['esb-video']['unit_artifact'], 'services/esb-video/build/unit/w1700k-esb-videod')
        self.assertEqual(by_id['hub']['build_script'], 'services/hub/build.py')
        for spa in ('services/elrs/web/index.html', 'services/esb/web/index.html', 'services/droneid/web/index.html'):
            if (ROOT / spa).is_file():
                self.assertIn('Hub', (ROOT / spa).read_text(), spa)

    @unittest.skipUnless(shutil.which('busybox'), 'needs BusyBox')
    def test_busybox_reads_hub_and_sdr_scripts(self):
        scripts = [HUB_SCRIPT, SDR_SCRIPT]
        if ESB_VIDEO_SCRIPT.is_file():
            scripts.append(ESB_VIDEO_SCRIPT)
        for script in scripts:
            res = subprocess.run(['busybox', 'sh', '-n', str(script)], capture_output=True, text=True)
            self.assertEqual((res.returncode, res.stderr), (0, ''), script.name)

    def test_static_aarch64_unit_binary_smoke(self):
        cross = shutil.which('aarch64-linux-gnu-gcc')
        qemu = shutil.which('qemu-aarch64')
        if not cross or not qemu:
            self.skipTest('needs aarch64-linux-gnu-gcc and qemu-aarch64')
        env = dict(os.environ, CROSS_COMPILE='aarch64-linux-gnu-')
        res = subprocess.run([sys.executable, str(ROOT / 'services/hub/build.py'), 'unit'],
                             capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        for name in ('w1700k-hubd', 'w1700k-sdrd'):
            unit_bin = ROOT / 'services/hub/build/unit' / name
            self.assertTrue(unit_bin.is_file(), name)
            run = subprocess.run([qemu, str(unit_bin), '--port', '99999'], capture_output=True, text=True)
            self.assertEqual(run.returncode, 2, name)


@unittest.skipUnless(HUB_BIN.is_file(), f'build {HUB_BIN} first (uv run services/hub/build.py host)')
class HubDiagTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-hub-diag-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / 'fs'
        self.state_file = self.tmp / 'state.json'
        self.status_file = self.tmp / 'hub-status.json'
        self.port_file = self.tmp / 'port'

        def wf(rel, txt):
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(txt)

        wf('proc/version', 'Linux 6.6.11-w1700k aarch64 peer=192.168.77.2\n')
        wf('proc/uptime', '3665.12 14000.00\n')
        wf('proc/loadavg', '0.25 0.18 0.12 1/90 444\n')
        wf('proc/meminfo', 'MemTotal: 1984512 kB\nMemFree: 512000 kB\nMemAvailable: 757760 kB\n')
        wf('proc/device-tree/chosen/w1700k,board', 'w1700k\n')
        wf('proc/device-tree/model', 'W1700K Unit W1700K55443322 mac=de:ad:be:ef:12:34\n')
        wf('sys/class/hwmon/hwmon0/name', 'nct7802\n')
        wf('sys/class/hwmon/hwmon0/temp1_input', '43200\n')
        wf('sys/class/hwmon/hwmon0/temp2_input', '128000\n')
        wf('sys/class/hwmon/hwmon0/fan1_input', '2100\n')
        wf('sys/class/hwmon/hwmon0/pwm1', '140\n')
        wf('sys/class/ubi/ubi0/mtd_num', '2\n')
        wf('sys/class/ubi/ubi0/eraseblock_size', '126976\n')
        wf('sys/class/ubi/ubi0/total_eraseblocks', '250\n')
        wf('sys/class/ubi/ubi0/avail_eraseblocks', '42\n')
        wf('sys/class/ubi/ubi0/bad_peb_count', '1\n')
        wf('sys/class/ubi/ubi0/max_ec', '19\n')
        wf('sys/class/ubi/ubi0/reserved_for_bad', '20\n')
        wf('sys/class/ubi/ubi0_0/name', 'rootfs\n')
        wf('sys/class/ubi/ubi0_0/reserved_ebs', '60\n')
        wf('sys/class/ubi/ubi0_0/usable_eb_size', '126976\n')
        wf('sys/class/ubi/ubi0_0/data_bytes', '4911104\n')
        wf('sys/class/mtd/mtd0/name', 'system\n')
        wf('sys/class/mtd/mtd0/size', '33554432\n')
        wf('sys/class/mtd/mtd0/erasesize', '131072\n')
        wf('sys/class/mtd/mtd0/writesize', '2048\n')
        wf('sys/class/mtd/mtd0/oobsize', '64\n')
        wf('sys/class/mtd/mtd0/bad_blocks', '0\n')
        wf('sys/class/mtd/mtd0/ecc_failures', '0\n')
        wf('sys/class/mtd/mtd0/corrected_bits', '2\n')
        wf('sys/class/net/eth1/operstate', 'up\n')
        wf('sys/class/net/eth1/carrier', '1\n')
        wf('sys/class/net/eth1/speed', '5000\n')
        wf('sys/class/net/eth1/duplex', 'full\n')
        wf('sys/class/net/eth1/mtu', '9216\n')
        wf('sys/class/net/eth1/address', 'aa:bb:cc:dd:ee:ff\n')
        wf('sys/class/net/eth1/statistics/rx_packets', '1000\n')
        wf('sys/class/net/eth1/statistics/tx_packets', '2000\n')
        wf('sys/class/net/eth1/statistics/rx_dropped', '3\n')
        wf('sys/class/net/eth1/statistics/tx_dropped', '0\n')
        wf('sys/class/net/eth1/statistics/rx_errors', '0\n')
        wf('sys/class/net/eth1/statistics/tx_errors', '0\n')
        wf('sys/bus/pci/devices/0000:01:00.0/vendor', '0x14c3\n')
        wf('sys/bus/pci/devices/0000:01:00.0/device', '0x7990\n')
        wf('sys/bus/pci/devices/0000:01:00.0/current_link_speed', '8.0 GT/s PCIe\n')
        wf('sys/bus/pci/devices/0000:01:00.0/current_link_width', '2\n')
        os.symlink('/sys/bus/pci/drivers/w1700k_sdr', self.root / 'sys/bus/pci/devices/0000:01:00.0/driver')
        wf('sys/module/w1700k_sdr/initstate', 'live\n')
        wf('sys/module/w1700k_sdr/refcnt', '1\n')
        wf('dev/w1700k-sdr', '{"abi":4,"driver":"w1700k_sdr","pci":"0000:01:00.0","online":true,"streaming":false}\n')
        wf('usr/share/w1700k/firmware/firmware.json',
           '{"schema":4,"images":[{"role":"wm","sha256":"0123456789abcdef9999"}]}\n')
        self.state_file.write_text(json.dumps({
            'loaded': True, 'tx': False, 'session': 'sniffer',
            'busy': 'wifi_ssid=PrivateNet wpa_psk=VerySecret123',
            'firmware_sha256': '0123456789abcdef9999',
        }))

        self.proc = subprocess.Popen(
            [
                str(HUB_BIN), '--listen', '127.0.0.1', '--port', '0',
                '--state', str(self.state_file),
                '--status', str(self.status_file),
                '--port-file', str(self.port_file),
                '--diag-root', str(self.root),
                '--hwmon-dir', str(self.root / 'sys/class/hwmon'),
                '--net-dir', str(self.root / 'sys/class/net'),
                '--work-dir', str(self.tmp),
                '--board-file', str(self.root / 'proc/device-tree/chosen/w1700k,board'),
                '--meminfo-file', str(self.root / 'proc/meminfo'),
                '--uptime-file', str(self.root / 'proc/uptime'),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(self._stop)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self.port_file.is_file() and self.port_file.read_text().strip().isdigit():
                self.port = int(self.port_file.read_text().strip())
                if self.port > 0:
                    break
            time.sleep(0.02)
        else:
            self.fail('w1700k-hubd did not bind port for HubDiagTest')

    def _stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()

    def _get(self, path):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        try:
            c.request('GET', path)
            r = c.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            c.close()

    def test_api_diag_json_txt_download_and_redaction(self):
        # Verify Hub HTML exposes Diagnostics drawer with relative ./api/diag path
        st_h, _, html = self._get('/')
        self.assertEqual(st_h, 200)
        self.assertIn(b'id="btn-diag"', html)
        self.assertIn(b'./api/diag', html)
        self.assertIn(b'Copy Redacted Report', html)

        # GET /api/diag JSON
        st, hdrs, raw = self._get('/api/diag')
        self.assertEqual(st, 200)
        self.assertIn('application/json', hdrs.get('Content-Type', ''))
        text = raw.decode('utf-8')
        for forbidden in ('55443322', 'de:ad:be:ef:12:34', 'aa:bb:cc:dd:ee:ff', '192.168.77.2', 'PrivateNet', 'VerySecret123'):
            self.assertNotIn(forbidden, text, f'leaked private token: {forbidden}')
        d = json.loads(text)
        self.assertTrue(d['redacted'])
        self.assertEqual(d['system']['board'], 'w1700k')
        self.assertIn('W1700K<REDACTED>', d['system']['model'])
        self.assertEqual(d['system']['uptime_s'], 3665)
        self.assertEqual(d['memory']['avail_mb'], 740)
        self.assertEqual(d['storage']['ubi_devices'][0]['max_ec'], 19)
        self.assertEqual(d['storage']['ubi_devices'][0]['bad_pebs'], 1)
        self.assertEqual(d['storage']['ubi_volumes'][0]['name'], 'rootfs')
        self.assertEqual(d['storage']['mtd'][0]['name'], 'system')
        self.assertEqual(d['network'][0]['iface'], 'eth1')
        self.assertEqual(d['network'][0]['speed_mbps'], 5000)
        self.assertEqual(d['network'][0]['rx_dropped'], 3)
        self.assertTrue(d['driver']['device_present'])
        self.assertEqual(d['driver']['module_state'], 'live')
        self.assertTrue(d['driver']['status']['online'])
        self.assertEqual(d['driver']['pci'][0]['slot'], '0000:01:00.0')
        self.assertTrue(any(s['id'] == 'hub' and s['running'] for s in d['services']))

        # GET /api/diag?format=txt&download=1
        st2, hdrs2, raw2 = self._get('/api/diag?format=txt&download=1')
        self.assertEqual(st2, 200)
        self.assertIn('text/plain', hdrs2.get('Content-Type', ''))
        self.assertIn('w1700k-diag.txt', hdrs2.get('Content-Disposition', ''))
        txt = raw2.decode('utf-8')
        self.assertIn('Sanitized Diagnostics Report', txt)
        self.assertIn('max_ec: 19', txt)
        self.assertNotIn('aa:bb:cc:dd:ee:ff', txt)
        self.assertNotIn('PrivateNet', txt)

        # GET /api/diag?download=1 (JSON attachment)
        st3, hdrs3, raw3 = self._get('/api/diag?download=1')
        self.assertEqual(st3, 200)
        self.assertIn('w1700k-diag.json', hdrs3.get('Content-Disposition', ''))
        self.assertEqual(json.loads(raw3)['system']['board'], 'w1700k')

    def test_diag_c_unit_tests(self):
        cc = shutil.which('gcc') or shutil.which('cc')
        if not cc:
            self.skipTest('needs gcc or cc')
        exe = self.tmp / 'diag_check'
        res = subprocess.run(
            [cc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
             str(ROOT / 'services/hub/tests/diag_check.c'),
             str(HUB_SRC / 'diag.c'), str(HUB_SRC / 'health.c'), '-o', str(exe)],
            capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('ALL TESTS PASSED', run.stdout)


@unittest.skipUnless(HUB_BIN.is_file(), f'build {HUB_BIN} first (uv run services/hub/build.py host)')
class HubLogsAndCrashLoopTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-hub-logs-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.logs_dir = self.tmp / 'logs'
        self.logs_dir.mkdir()
        self.port_file = self.tmp / 'port'
        self.proc = subprocess.Popen(
            [
                str(HUB_BIN), '--listen', '127.0.0.1', '--port', '0',
                '--state', str(self.tmp / 'state.json'),
                '--status', str(self.tmp / 'status.json'),
                '--port-file', str(self.port_file),
                '--logs-dir', str(self.logs_dir),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(self._stop)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self.port_file.is_file() and self.port_file.read_text().strip().isdigit():
                self.port = int(self.port_file.read_text().strip())
                if self.port > 0:
                    break
            time.sleep(0.02)
        else:
            self.fail('w1700k-hubd did not bind port for HubLogsAndCrashLoopTest')

    def _stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()

    def _req(self, method, path):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        try:
            c.request(method, path)
            r = c.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            c.close()

    def test_api_logs_tail_redaction_traversal_and_crash_loop_telemetry(self):
        # 1) SPA exposes zero-CDN Logs drawer, relative ./api/logs/ path, and Crash-Loop badge
        st_h, _, html = self._req('GET', '/')
        self.assertEqual(st_h, 200)
        for token in (b'id="logs-modal"', b'./api/logs/', b'Crash-Loop', b'id="btn-logs-refresh"', b'id="btn-logs-copy"'):
            self.assertIn(token, html)

        # 2) Initially empty logs & zero restarts across all services
        st, _, raw = self._req('GET', '/api/services')
        self.assertEqual(st, 200)
        svcs = {s['id']: s for s in json.loads(raw)['services']}
        self.assertEqual(svcs['sniffer']['restarts'], 0)
        self.assertFalse(svcs['sniffer']['crash_loop'])

        st, _, raw = self._req('GET', '/api/logs/sniffer?tail=200')
        self.assertEqual(st, 200)
        d = json.loads(raw)
        self.assertTrue(d['ok'])
        self.assertEqual((d['service'], d['restarts'], d['crash_loop'], d['lines']), ('sniffer', 0, False, []))

        # 3) Write rotated .log.1 + .log with sensitive strings + 3 recent crashes in .restarts
        now = int(time.time())
        (self.logs_dir / 'sniffer.log.1').write_text(
            'old-1 boot sn=W1700K1234ABCD\n'
            'old-2 mac=aa:bb:cc:dd:ee:ff\n'
        )
        (self.logs_dir / 'sniffer.log').write_text(
            'cur-3 peer=192.168.42.99 wifi_ssid="HomeNet" wpa_psk=SuperSecret99\n'
            'cur-4 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKey user@host\n'
            'cur-5 w1700k-sniffd: listening on ch 1-13\n'
        )
        (self.logs_dir / 'sniffer.restarts').write_text(
            f'count=4\nlast_exit={now - 2}\nlast_code=139\n'
            f'timestamps={now - 200},{now - 40},{now - 15},{now - 2}\n'
        )
        (self.logs_dir / 'hub.log').write_text('w1700k-hubd: ready\n')

        # /api/services surfaces restarts=4 and crash_loop=True for sniffer
        st, _, raw = self._req('GET', '/api/services')
        self.assertEqual(st, 200)
        svcs = {s['id']: s for s in json.loads(raw)['services']}
        self.assertEqual(svcs['sniffer']['restarts'], 4)
        self.assertTrue(svcs['sniffer']['crash_loop'])
        self.assertFalse(svcs['esb']['crash_loop'])

        # GET /api/logs/sniffer?tail=200 returns all 5 redacted lines across .log.1 + .log
        st, _, raw = self._req('GET', '/api/logs/sniffer?tail=200')
        self.assertEqual(st, 200)
        text = raw.decode('utf-8')
        for secret in ('1234ABCD', 'aa:bb:cc:dd:ee:ff', '192.168.42.99', 'HomeNet', 'SuperSecret99', 'AAAAC3NzaC1'):
            self.assertNotIn(secret, text)
        d = json.loads(text)
        self.assertTrue(d['redacted'])
        self.assertEqual(d['restarts'], 4)
        self.assertEqual(d['recent_restarts'], 3)
        self.assertTrue(d['crash_loop'])
        self.assertEqual(d['last_code'], 139)
        self.assertEqual(d['line_count'], 5)
        self.assertFalse(d['truncated'])
        self.assertIn('W1700K<REDACTED>', d['lines'][0])
        self.assertIn('XX:XX:XX:XX:XX:XX', d['lines'][1])
        self.assertEqual(d['lines'][-1], 'cur-5 w1700k-sniffd: listening on ch 1-13')

        # tail=2 returns only newest 2 lines with truncated=True
        st, _, raw = self._req('GET', '/api/logs/sniffer?tail=2')
        self.assertEqual(st, 200)
        d2 = json.loads(raw)
        self.assertEqual(d2['line_count'], 2)
        self.assertTrue(d2['truncated'])
        self.assertEqual(d2['lines'][-1], 'cur-5 w1700k-sniffd: listening on ch 1-13')
        self.assertTrue(d2['lines'][0].startswith('cur-4 '))

        # GET /api/logs/hub works cleanly
        st, _, raw = self._req('GET', '/api/logs/hub')
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)['lines'], ['w1700k-hubd: ready'])

        # Path traversal, unknown service, uninstalled tx, invalid tail, and non-GET rejected
        for method, path, expected in [
            ('GET', '/api/logs/../etc/passwd', 400),
            ('GET', '/api/logs/%2e%2e', 400),
            ('GET', '/api/logs/sniffer/extra', 400),
            ('GET', '/api/logs/', 400),
            ('GET', '/api/logs/unknown', 404),
            ('GET', '/api/logs/tx', 404),
            ('GET', '/api/logs/sniffer?tail=0', 400),
            ('GET', '/api/logs/sniffer?tail=-5', 400),
            ('GET', '/api/logs/sniffer?tail=abc', 400),
            ('POST', '/api/logs/sniffer', 405),
        ]:
            with self.subTest(method=method, path=path):
                code, _, _ = self._req(method, path)
                self.assertEqual(code, expected)

    def test_logcap_wrapper_bounded_rotation_and_crash_loop_e2e(self):
        logcap = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-logcap'
        self.assertTrue(logcap.is_file())
        run_dir = self.tmp / 'run-esb'
        run_dir.mkdir()
        env = dict(
            os.environ,
            W1700K_LOG_DIR=str(self.logs_dir),
            W1700K_LOG_MAX_BYTES='1024',
            W1700K_LOGCAP_BACKOFF='0',
        )

        # 1) Intentional stop (hold file exists): rotates bounded logs at <=1024 B, restarts stays 0
        (run_dir / 'hold').write_text('')
        res = subprocess.run(
            ['sh', str(logcap), 'esb', str(run_dir), '--',
             'sh', '-c', 'i=0; while [ "$i" -lt 80 ]; do echo "esb-burst-line-$i 0123456789abcdef"; i=$((i+1)); done; echo "stderr-final" >&2'],
            capture_output=True, text=True, env=env, timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        log_cur = self.logs_dir / 'esb.log'
        log_prev = self.logs_dir / 'esb.log.1'
        self.assertTrue(log_cur.is_file())
        self.assertTrue(log_prev.is_file())
        self.assertLessEqual(log_cur.stat().st_size, 1024)
        self.assertLessEqual(log_prev.stat().st_size, 1024)
        self.assertFalse((self.logs_dir / 'esb.restarts').exists())
        self.assertIn('stderr-final', log_cur.read_text())

        # 2) Three rapid unexpected crashes (hold removed) -> live Hub reports crash_loop=True
        (run_dir / 'hold').unlink()
        for idx in range(3):
            c_res = subprocess.run(
                ['sh', str(logcap), 'esb', str(run_dir), '--',
                 'sh', '-c', f'echo "crash-run-{idx} mac=11:22:33:44:55:66" >&2; exit 7'],
                capture_output=True, text=True, env=env, timeout=15,
            )
            self.assertEqual(c_res.returncode, 7)

        st, _, raw = self._req('GET', '/api/services')
        self.assertEqual(st, 200)
        esb_svc = {s['id']: s for s in json.loads(raw)['services']}['esb']
        self.assertEqual(esb_svc['restarts'], 3)
        self.assertTrue(esb_svc['crash_loop'])

        st, _, raw = self._req('GET', '/api/logs/esb?tail=20')
        self.assertEqual(st, 200)
        d = json.loads(raw)
        self.assertEqual(d['restarts'], 3)
        self.assertEqual(d['last_code'], 7)
        self.assertTrue(d['crash_loop'])
        joined = '\n'.join(d['lines'])
        self.assertIn('crash-run-2', joined)
        self.assertIn('XX:XX:XX:XX:XX:XX', joined)
        self.assertNotIn('11:22:33:44:55:66', joined)

        # 3) Non-writable log dir falls back gracefully without failing daemon startup
        ro_env = dict(env, W1700K_LOG_DIR='/proc/nonexistent-w1700k-log-dir')
        fb = subprocess.run(
            ['sh', str(logcap), 'esb', str(run_dir), '--', 'sh', '-c', 'echo fallback-ok'],
            capture_output=True, text=True, env=ro_env, timeout=10,
        )
        self.assertEqual(fb.returncode, 0, fb.stderr)
        self.assertEqual(fb.stdout.strip(), 'fallback-ok')


if __name__ == '__main__':
    unittest.main()
