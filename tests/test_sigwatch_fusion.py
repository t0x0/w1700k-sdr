# SPDX-License-Identifier: MIT
"""Integration tests for SigWatch GNSS Jamming/Spoofing Fusion & Cross-Service Event Bus (T0-13)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / 'services/sigwatch/build/host/w1700k-sigwatchd'
SPA = ROOT / 'services/sigwatch/web/index.html'
WRAPPER = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-sigwatch'


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _http_get_json(port, path):
    with urllib.request.urlopen(f'http://127.0.0.1:{port}{path}', timeout=3) as r:
        assert r.status == 200
        return json.loads(r.read().decode())


def _wait_http(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            return _http_get_json(port, '/api/status')
        except Exception:
            time.sleep(0.05)
    raise AssertionError(f'sigwatchd did not start on :{port}')


def _make_mock_gps_server(port, event_q):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            if self.path != '/events':
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.send_header('Cache-Control', 'no-cache')
            self.end_headers()
            try:
                while True:
                    payload = event_q.get(timeout=0.5)
                    if payload is None:
                        break
                    line = f'data: {json.dumps(payload)}\n\n'.encode()
                    self.wfile.write(line)
                    self.wfile.flush()
            except Exception:
                pass

    srv = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


@pytest.fixture(scope='module')
def sigwatch_bin():
    if not BIN.exists():
        subprocess.run(['uv', 'run', str(ROOT / 'services/sigwatch/build.py'), 'host'],
                       check=True, cwd=ROOT)
    assert BIN.exists()
    return BIN


def test_gnss_reconnect_jamming_and_spoofing(sigwatch_bin, tmp_path):
    """sigwatchd stays healthy when gpsd is absent, auto-reconnects, and fires GNSS_JAM + GNSS_SPOOF."""
    http_port = _free_port()
    gps_port = _free_port()
    sock_path = tmp_path / 'events.sock'
    status_path = tmp_path / 'status.json'

    proc = subprocess.Popen(
        [
            str(sigwatch_bin),
            '--listen', '127.0.0.1',
            '--port', str(http_port),
            '--no-wifi', '--no-ble', '--no-dfs',
            '--gps-url', f'http://127.0.0.1:{gps_port}/events',
            '--events-sock', str(sock_path),
            '--status', str(status_path),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    srv = None
    try:
        # 1. gpsd is NOT running yet: sigwatchd must respond cleanly without blocking.
        st = _wait_http(http_port)
        assert st['state'] == 'running'
        assert st['gnss_connected'] is False
        assert st['bus_listening'] is True
        assert sock_path.exists()
        assert stat.S_IMODE(os.stat(sock_path).st_mode) == 0o600

        # 2. Bring up mock gpsd SSE server; sigwatchd should reconnect automatically.
        q = queue.Queue()
        srv = _make_mock_gps_server(gps_port, q)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            st = _http_get_json(http_port, '/api/status')
            if st['gnss_connected']:
                break
            time.sleep(0.1)
        assert st['gnss_connected'] is True

        # 3. Feed 5 clean warmup samples at synthetic (37.0, -122.0)
        def clean_msg(lat=37.0, lon=-122.0, agc_db=48.0, rf_status='clean', peak_db=5.0, sweeps=0):
            return {
                'fix': {'valid': True, 'dims': 3, 'lat': lat, 'lon': lon, 'alt_msl': 100.0},
                'rf': {
                    'status': rf_status,
                    'agc': {'valid': True, 'agc_db': agc_db, 'lna': 1, 'pga': 4, 'lock': 1},
                    'jam': {'scanning': False, 'sweeps_done': sweeps, 'peak_db': peak_db, 'peak_mhz': 1575.42},
                },
                'sats_summary': {'used': 8, 'tracked': 10, 'max_snr': 43, 'by_const': {'GP': [4, 5], 'GL': [4, 5]}},
                'sats': [
                    {'c': 'GP', 'prn': 1, 'el': 50, 'snr': 43, 'used': True},
                    {'c': 'GL', 'prn': 65, 'el': 40, 'snr': 41, 'used': True},
                ],
            }

        for _ in range(5):
            q.put(clean_msg())
            time.sleep(0.05)

        # 4. Trigger sustained AGC drop jamming (-14 dB for 3 ticks)
        for _ in range(3):
            q.put(clean_msg(agc_db=34.0))
            time.sleep(0.05)

        # 5. Wait >= 0.25s then send impossible kinematic jump (> 5 km in < 1s -> GNSS_SPOOF)
        time.sleep(0.3)
        q.put(clean_msg(lat=37.06, lon=-122.0, agc_db=48.0))

        deadline = time.monotonic() + 3.0
        snap = None
        while time.monotonic() < deadline:
            snap = _http_get_json(http_port, '/api/snapshot')
            cats = snap['status']['categories']
            if cats.get('GNSS_JAM', 0) >= 1 and cats.get('GNSS_SPOOF', 0) >= 1:
                break
            time.sleep(0.1)

        assert snap is not None
        assert snap['status']['categories']['GNSS_JAM'] >= 1
        assert snap['status']['categories']['GNSS_SPOOF'] >= 1
        assert snap['status']['threat_score'] >= 10
        assert snap['gnss']['jam_events'] >= 1
        assert snap['gnss']['spoof_events'] >= 1
        alert_cats = {a['category'] for a in snap['alerts']}
        assert 'GNSS_JAM' in alert_cats
        assert 'GNSS_SPOOF' in alert_cats
        # Ensure spoofed jump did not overwrite last valid GPS fix
        assert abs(snap['status']['gps']['lat'] - 37.0) < 1e-4

        # 6. Send valid and invalid datagrams onto the Unix event bus socket
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as dgram:
            dgram.sendto(json.dumps({
                'source': 'droneid', 'severity': 'alert', 'category': 'DRONE_RID',
                'title': 'DJI OcuSync DroneID', 'detail': 'model=Mavic alt=50m',
                'freq_mhz': 2437, 'rssi': -61,
            }).encode(), str(sock_path))
            dgram.sendto(json.dumps({
                'source': 'elrs', 'severity': 'caution', 'category': 'RF_LINK',
                'title': 'ExpressLRS Link Lock', 'detail': 'rate=F500 ch=40',
                'freq_mhz': 2440, 'rssi': -55,
            }).encode(), str(sock_path))
            # Invalid datagrams: disallowed source, invalid severity, malformed
            dgram.sendto(b'{"source":"rogue","severity":"alert","title":"nope"}', str(sock_path))
            dgram.sendto(b'{"source":"esb","severity":"fatal","title":"nope"}', str(sock_path))
            dgram.sendto(b'not-json-at-all', str(sock_path))

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            snap = _http_get_json(http_port, '/api/snapshot')
            if snap['status']['bus_events'] >= 2 and snap['status']['bus_rejected'] >= 3:
                break
            time.sleep(0.05)

        assert snap['status']['bus_events'] == 2
        assert snap['status']['bus_rejected'] == 3
        sources = {a['source'] for a in snap['alerts']}
        assert 'gpsd' in sources
        assert 'droneid' in sources
        assert 'elrs' in sources
        assert 'rogue' not in sources

        q.put(None)
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=5)

    # Clean shutdown must unlink the Unix socket
    assert not sock_path.exists()


def test_spa_and_wrapper_fusion_support(tmp_path):
    """SPA has zero CDN deps, safe fusion UI elements; wrapper emits --gps-url and --events-sock."""
    html = SPA.read_text()
    assert 'https://' not in html and 'http://' not in html.replace("'http://'", '')
    for needle in ('GNSS_JAM', 'GNSS_SPOOF', 'FUSED', 'p-gnss', 'p-bus', 's-fusion', './api/alerts'):
        assert needle in html

    conf = tmp_path / 'sigwatch.conf'
    conf.write_text('SIGWATCH_PORT=57018\n')
    env = os.environ.copy()
    env['W1700K_SIGWATCH_CONF'] = str(conf)
    env['W1700K_SNIFFER_CONF'] = str(tmp_path / 'missing-sniffer.conf')
    env['W1700K_GPSVIEW_CONF'] = str(tmp_path / 'missing-gpsview.conf')
    env['W1700K_NETWORK_CONF'] = str(tmp_path / 'missing-network.conf')
    env['W1700K_SIGWATCH_RUN'] = str(tmp_path / 'run')
    res = subprocess.run(['sh', str(WRAPPER), 'args'], env=env, capture_output=True, text=True, check=True)
    args = res.stdout.splitlines()
    assert '--gps-url' in args
    assert 'http://10.77.0.1:57019/events' in args
    assert '--events-sock' in args
    assert '/tmp/w1700k-events.sock' in args
