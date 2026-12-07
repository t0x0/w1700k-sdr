#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tests for T2-13: Continuous Multi-Constellation L1 GNSS RF Waterfall & RTK Baseline Scope."""
import http.client
import json
import lzma
import math
import os
from pathlib import Path
import pty
import re
import select
import shutil
import socket
import subprocess
import tempfile
import termios
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
GPS_DIR = ROOT / 'services' / 'gps'
GPSD_BIN = GPS_DIR / 'build' / 'host' / 'w1700k-gpsd'
WEB_HTML = GPS_DIR / 'web' / 'index.html'


def nmea(body):
    cs = 0
    for b in body.encode('ascii'):
        cs ^= b
    return f'${body}*{cs:02X}\r\n'.encode('ascii')


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def build_pairjam_stream(band, start_hz, step_hz=410025, bw_hz=2046000,
                         spur_sw=5, spur_val=4800, floor_val=400,
                         seq_stride=10, emit_jam4=False):
    """Build a realistic AG3352Q V2.6.0 10-sweep $PAIRJAM stream for a constellation band."""
    out = bytearray()
    if emit_jam4:
        # Live AG3352Q emits $PAIRJAM,4*54 tuning/busy heartbeat before $PAIRJAM,1 on GLO/BDS
        out.extend(nmea('PAIRJAM,4'))
    out.extend(nmea(f'PAIRJAM,1,1,{start_hz},10,{step_hz},{bw_hz},1'))
    chunk_lens = [49, 49, 49, 48, 36]
    for sw in range(10):
        if emit_jam4 and sw in (1, 3, 6):
            # Interleaved $PAIRJAM,4 heartbeat between sweeps on GLONASS G1 / BeiDou B1I
            out.extend(nmea('PAIRJAM,4'))
        out.extend(nmea('PAIRJAM,3,1'))
        for ch, clen in enumerate(chunk_lens):
            if ch == 4:
                out.extend(b'\x04$+#\x90\x01\xb2\xdc\xc7]\x08R\x00\x00\xd3\x00\x20\xff\x01\x02')
            seq = sw * seq_stride + ch + 1
            bins = [floor_val] * clen
            if sw == spur_sw and ch == 1:
                bins[12] = spur_val
            out.extend(nmea(f'PAIRJAM,2,{seq},' + ','.join(str(v) for v in bins)))
    return bytes(out)


def ddmm_lat(deg):
    hemi = 'N' if deg >= 0 else 'S'
    a = abs(deg)
    d = int(a)
    m = (a - d) * 60.0
    return f'{d:02d}{m:09.6f}', hemi


def ddmm_lon(deg):
    hemi = 'E' if deg >= 0 else 'W'
    a = abs(deg)
    d = int(a)
    m = (a - d) * 60.0
    return f'{d:03d}{m:09.6f}', hemi


def make_gga(sec_idx, lat, lon, alt, q=4, sats=14, hdop=0.65):
    hh = (12 + sec_idx // 3600) % 24
    mm = (sec_idx // 60) % 60
    ss = sec_idx % 60
    if q == 0:
        return nmea(f'GNGGA,{hh:02d}{mm:02d}{ss:02d}.000,,,,,0,00,99.9,,M,,M,,')
    la, lah = ddmm_lat(lat)
    lo, loh = ddmm_lon(lon)
    return nmea(f'GNGGA,{hh:02d}{mm:02d}{ss:02d}.000,{la},{lah},{lo},{loh},{q},{sats:02d},{hdop:.2f},{alt:.3f},M,-29.0,M,,')


class GpsSpaHygieneAndNodeTests(unittest.TestCase):
    def test_spa_hygiene_relative_urls_and_node_logic(self):
        html = WEB_HTML.read_text(encoding='utf-8')
        for forbidden in ('innerHTML', 'outerHTML', 'document.write', 'https://', 'http://'):
            self.assertNotIn(forbidden, html, f'forbidden token {forbidden!r} in GPS SPA')

        for rel in ("'./api/status'", "'./api/control'", "'./api/waterfall", "'./events'", "./api/rtcm/download"):
            self.assertIn(rel, html)
        self.assertIn("location.pathname.startsWith('/svc/')", html)

        for marker in (
            'id="wf-canvas"', 'id="btn-wf-cont"', 'id="btn-wf-split"',
            'id="btn-wf-b0"', 'id="btn-wf-b1"', 'id="btn-wf-b2"', 'id="btn-wf-clear"',
            'id="rtk-scatter-cv"', 'id="rtk-drift-cv"', 'id="btn-rtk-ref"', 'id="btn-rtk-rst"',
            'id="v-rtk-cep"', 'id="v-rtk-rms"', "addEventListener('waterfall'",
        ):
            self.assertIn(marker, html, f'missing T2-13 marker {marker!r}')

        xz_size = len(lzma.compress(html.encode('utf-8')))
        self.assertLess(xz_size, 30 * 1024, f'compressed GPS SPA too large: {xz_size} B')

        scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.S)
        self.assertEqual(len(scripts), 1)
        if not shutil.which('node'):
            self.skipTest('node not available')
        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as tf:
            tf.write(scripts[0])
            js_path = Path(tf.name)
        self.addCleanup(js_path.unlink, True)
        subprocess.run(['node', '--check', str(js_path)], check=True)

        node_test = r"""
const fs = require('fs');
const assert = require('assert');
const src = fs.readFileSync(process.argv[1], 'utf8');

function extractFn(name) {
  const idx = src.indexOf('function ' + name + '(');
  if (idx < 0) throw new Error('missing ' + name);
  let depth = 0, i = src.indexOf('{', idx), start = idx;
  for (; i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}') { depth--; if (depth === 0) return src.slice(start, i + 1); }
  }
  throw new Error('unbalanced ' + name);
}

const fns = [
  'fmtMetricLen', 'pickScatterScale', 'fixQualityMeta',
  'wfDbToRgb', 'mergeWaterfallSweep', 'selectedRotationBands'
];
const api = new Function(fns.map(extractFn).join('\n') + '\nreturn {' + fns.join(',') + '};')();

assert.strictEqual(api.fmtMetricLen(0.015), '15.0 mm');
assert.strictEqual(api.fmtMetricLen(-0.025), '−25.0 mm');
assert.strictEqual(api.fmtMetricLen(0.42), '42.0 cm');
assert.strictEqual(api.fmtMetricLen(12.345), '12.35 m');
assert.strictEqual(api.fmtMetricLen(NaN), '—');

assert.strictEqual(api.pickScatterScale(0.01), 0.02);
assert.strictEqual(api.pickScatterScale(0.15), 0.2);
assert.strictEqual(api.pickScatterScale(1.2), 2.0);

assert.strictEqual(api.fixQualityMeta(4).label, 'RTK Fix');
assert.strictEqual(api.fixQualityMeta(5).label, 'RTK Float');
assert.strictEqual(api.fixQualityMeta(2).label, 'WAAS');
assert.strictEqual(api.fixQualityMeta(1).label, '3D / 2D');
assert.strictEqual(api.fixQualityMeta(0).label, 'No Fix');

const cLow = api.wfDbToRgb(-4);
const cHigh = api.wfDbToRgb(22);
assert.ok(cHigh[0] > cLow[0] + 150);

const store = { 0: [], 1: [], 2: [] };
for (let i = 1; i <= 70; i++) {
  api.mergeWaterfallSweep(store, { seq: i, band: 0, peak_db: i * 0.1, bins_db: [0] }, 64);
}
assert.strictEqual(store[0].length, 64);
assert.strictEqual(store[0][0].seq, 7);
assert.strictEqual(store[0][63].seq, 70);
// Duplicate seq ignored
api.mergeWaterfallSweep(store, { seq: 70, band: 0, peak_db: 9.9, bins_db: [1] }, 64);
assert.strictEqual(store[0].length, 64);
assert.strictEqual(store[0][63].peak_db, 9.9);
// Invalid band ignored
api.mergeWaterfallSweep(store, { seq: 99, band: 9, peak_db: 1 }, 64);
assert.strictEqual(store[9], undefined);

assert.deepStrictEqual(api.selectedRotationBands(true, false, true), [0, 2]);
assert.deepStrictEqual(api.selectedRotationBands(false, false, false), [0]);

console.log('NODE_GPS_WATERFALL_RTK_OK');
"""
        res = subprocess.run(['node', '-e', node_test, str(js_path)],
                             capture_output=True, text=True, check=True)
        self.assertIn('NODE_GPS_WATERFALL_RTK_OK', res.stdout)


@unittest.skipUnless(GPSD_BIN.is_file(), f'build {GPSD_BIN} first (uv run services/gps/build.py host)')
class GpsWaterfallRtkDaemonTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-gpsd-wf-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.master_fd, self.slave_fd = pty.openpty()
        for fd in (self.master_fd, self.slave_fd):
            attrs = termios.tcgetattr(fd)
            attrs[0] = 0
            attrs[1] = 0
            attrs[3] = 0
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
        self.slave_path = os.ttyname(self.slave_fd)
        self.addCleanup(self._close_pty)

        self.port_file = self.tmp / 'port'
        self.status_file = self.tmp / 'status.json'
        self.proc = subprocess.Popen(
            [
                str(GPSD_BIN),
                '--listen', '127.0.0.1',
                '--port', '0',
                '--raw-port', str(free_port()),
                '--nmea-port', str(free_port()),
                '--device', self.slave_path,
                '--baud', '921600',
                '--mode', 'waas',
                '--rate-ms', '1000',
                '--status', str(self.status_file),
                '--port-file', str(self.port_file),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(self._stop_proc)

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self.port_file.is_file() and self.port_file.read_text().strip().isdigit():
                self.http_port = int(self.port_file.read_text().strip())
                if self.http_port > 0:
                    break
            time.sleep(0.02)
        else:
            self.fail('w1700k-gpsd did not write bound port file')

    def _close_pty(self):
        for fd in (self.master_fd, self.slave_fd):
            try:
                os.close(fd)
            except OSError:
                pass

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

    def http_req(self, method, path, body=None):
        c = http.client.HTTPConnection('127.0.0.1', self.http_port, timeout=5)
        hdrs = {'Content-Type': 'application/json'} if body is not None else {}
        try:
            c.request(method, path, body=body, headers=hdrs)
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()

    def pump_pty_responder(self, stop_ev, seen_cmds):
        """Mock AG3352Q V2.6.0 responder with exact per-band stride, step_hz, and $PAIRJAM,4 heartbeats."""
        # (start_hz, step_hz, bw_hz, spur_sw, spur_val, seq_stride, emit_jam4)
        band_params = {
            0: (1573369900, 410025, 2046000, 5, 4800, 10, False),  # GPS L1 (~21.6 dB spur, stride 10)
            1: (1596022900, 1195425, 8334500, 7, 2400, 5, True),   # GLONASS G1 (~15.6 dB, stride 5 + PAIRJAM,4!)
            2: (1558100800, 599445, 4092000, 6, 1200, 10, True),   # BeiDou B1I (~9.5 dB, stride 10 + PAIRJAM,4!)
        }
        buf = ''
        while not stop_ev.is_set():
            r, _, _ = select.select([self.master_fd], [], [], 0.04)
            if not r:
                continue
            try:
                chunk = os.read(self.master_fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk.decode('ascii', errors='ignore')
            while '\n' in buf:
                line, buf = buf.split('\n', 1)
                line = line.strip()
                if not (line.startswith('$PAIR') and '*' in line):
                    continue
                body = line[1:line.index('*')]
                parts = body[4:].split(',')
                if not parts[0].isdigit():
                    continue
                cid = int(parts[0])
                os.write(self.master_fd, nmea(f'PAIR001,{cid},0'))
                if cid == 392 and len(parts) >= 2 and parts[1].isdigit():
                    b = int(parts[1])
                    seen_cmds.append((392, b))
                    os.write(self.master_fd, nmea('PAIRAGC,1000,5200,5220,5180,5200,0,4,1'))
                    st_hz, step_hz, bw_hz, spur_sw, spur_val, stride, jam4 = band_params.get(
                        b, (1573369900, 410025, 2046000, 5, 400, 10, False))
                    os.write(self.master_fd, build_pairjam_stream(
                        b, st_hz, step_hz, bw_hz, spur_sw, spur_val, 400, stride, jam4))
                else:
                    seen_cmds.append((cid, None))

    def test_continuous_3band_waterfall_rotation_and_sse_events(self):
        # 1. Boot default: continuous rotation MUST be OFF
        code, raw = self.http_req('GET', '/api/status')
        self.assertEqual(code, 200)
        st0 = json.loads(raw)
        self.assertFalse(st0['rf']['jam']['continuous'])
        self.assertEqual(st0['rf']['jam']['wf_seq'], 0)

        code, wf0 = self.http_req('GET', '/api/waterfall')
        self.assertEqual(code, 200)
        wfj0 = json.loads(wf0)
        self.assertFalse(wfj0['continuous'])
        self.assertEqual(wfj0['seq'], 0)

        # Validation rejects bad inputs cleanly with 400
        for bad_payload in (
            {'jam_bands': [9]},
            {'jam_bands': []},
            {'jam_dwell_ms': 10},
        ):
            c400, _ = self.http_req('POST', '/api/control', json.dumps(bad_payload))
            self.assertEqual(c400, 400, bad_payload)
        c400, _ = self.http_req('GET', '/api/waterfall?band=9')
        self.assertEqual(c400, 400)

        # 2. Start background PTY responder and SSE listener
        stop_ev = threading.Event()
        seen_cmds = []
        t_pty = threading.Thread(target=self.pump_pty_responder, args=(stop_ev, seen_cmds), daemon=True)
        t_pty.start()

        sse_wf_events = []

        def read_sse():
            s = socket.create_connection(('127.0.0.1', self.http_port), timeout=5)
            try:
                s.sendall(b'GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                s.settimeout(0.2)
                buf = b''
                cur_ev = None
                while not stop_ev.is_set() and len(sse_wf_events) < 3:
                    try:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    except socket.timeout:
                        continue
                    while b'\n' in buf:
                        line_b, buf = buf.split(b'\n', 1)
                        line = line_b.decode('utf-8', errors='replace').strip()
                        if line.startswith('event:'):
                            cur_ev = line[6:].strip()
                        elif line.startswith('data:'):
                            if cur_ev == 'waterfall':
                                sse_wf_events.append(json.loads(line[5:].strip()))
                            cur_ev = None
            finally:
                s.close()

        t_sse = threading.Thread(target=read_sse, daemon=True)
        t_sse.start()
        time.sleep(0.25)

        try:
            # Wait for init PAIR queue to drain before starting continuous rotation
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                _, sraw = self.http_req('GET', '/api/status')
                if json.loads(sraw)['control']['pending_cmds'] == 0:
                    break
                time.sleep(0.05)

            seen_cmds.clear()
            # 3. Enable opt-in continuous 3-band rotation (direct $PAIR392 0->1->2, NO $PAIR004 between bands!)
            code, resp = self.http_req(
                'POST', '/api/control',
                json.dumps({'jam_continuous': True, 'jam_bands': [0, 1, 2], 'jam_dwell_ms': 150}),
            )
            self.assertEqual(code, 200, resp)
            self.assertTrue(json.loads(resp)['jam_continuous'])

            # Wait until all 3 bands (0, 1, 2) have completed a full 10-sweep scan and entered the waterfall ring
            deadline = time.monotonic() + 8.0
            wf = None
            while time.monotonic() < deadline:
                _, wraw = self.http_req('GET', '/api/waterfall')
                wf = json.loads(wraw)
                counts = [wf['bands'][str(b)]['count'] for b in (0, 1, 2)]
                if all(c >= 1 for c in counts):
                    break
                time.sleep(0.10)

            self.assertIsNotNone(wf)
            self.assertTrue(wf['continuous'])
            # Must NOT have issued $PAIR004 between bands while rotating continuously!
            pair004_during = [c for c, _ in seen_cmds if c == 4]
            self.assertEqual(pair004_during, [], f'unexpected $PAIR004 during continuous rotation: {seen_cmds}')
            p392_bands = [b for c, b in seen_cmds if c == 392]
            self.assertEqual(p392_bands[:3], [0, 1, 2])

            for b in (0, 1, 2):
                binfo = wf['bands'][str(b)]
                self.assertGreaterEqual(binfo['count'], 1, f'band {b} missing sweep; seen={seen_cmds}')
                sw = binfo['sweeps'][-1]
                self.assertEqual(len(sw['bins_db']), 200)
                self.assertEqual(sw['agc_avg'], 5200)
            # Check distinct per-band peak dB & real AG3352Q frequency ranges (incl. GLONASS odd sweep 7!)
            self.assertGreater(wf['bands']['0']['sweeps'][-1]['peak_db'], 20.0)
            self.assertGreater(wf['bands']['1']['sweeps'][-1]['peak_db'], 14.0)
            self.assertGreater(wf['bands']['1']['sweeps'][-1]['peak_mhz'], 1603.0)
            self.assertLess(wf['bands']['2']['sweeps'][-1]['peak_db'], 12.0)
            self.assertGreater(wf['bands']['2']['sweeps'][-1]['peak_mhz'], 1560.0)

            # Single-band filtered endpoint
            code, b1_raw = self.http_req('GET', '/api/waterfall?band=1&limit=1')
            self.assertEqual(code, 200)
            b1 = json.loads(b1_raw)
            self.assertEqual(list(b1['bands'].keys()), ['1'])
            self.assertEqual(len(b1['bands']['1']['sweeps']), 1)

            # Live incremental SSE waterfall events received for all 3 bands
            t_sse.join(timeout=2.0)
            ev_bands = {ev['band'] for ev in sse_wf_events}
            self.assertTrue({0, 1, 2}.issubset(ev_bands), f'SSE waterfall bands={ev_bands}')

            # Stopping continuous rotation MUST issue $PAIR004 recovery!
            code, resp = self.http_req('POST', '/api/control', json.dumps({'jam_continuous': False}))
            self.assertEqual(code, 200)
            self.assertFalse(json.loads(resp)['jam_continuous'])
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if any(c == 4 for c, _ in seen_cmds):
                    break
                time.sleep(0.05)
            self.assertTrue(any(c == 4 for c, _ in seen_cmds), 'stopping continuous mode must send $PAIR004')

            code, resp = self.http_req('POST', '/api/control', json.dumps({'action': 'jam_waterfall_clear'}))
            self.assertEqual(code, 200)
            _, wraw2 = self.http_req('GET', '/api/waterfall')
            wf2 = json.loads(wraw2)
            self.assertEqual(wf2['seq'], 0)
            self.assertEqual([wf2['bands'][str(b)]['count'] for b in (0, 1, 2)], [0, 0, 0])
        finally:
            stop_ev.set()
            t_pty.join(timeout=2.0)
            t_sse.join(timeout=2.0)

    def test_rtk_baseline_drift_scope_stats_ref_and_transitions(self):
        # Feed synthetic GGA epochs across No Fix -> 3D -> WAAS -> RTK Float -> RTK Fix
        # Using synthetic round test coordinates (37.000000 N, 122.000000 W — zero private data)
        base_lat, base_lon, base_alt = 37.0000000, -122.0000000, 100.000
        m_per_deg_lat = 111319.5
        m_per_deg_lon = 111319.5 * math.cos(math.radians(base_lat))

        stream = bytearray()
        # 2 No-Fix epochs
        stream.extend(make_gga(0, 0, 0, 0, q=0))
        stream.extend(make_gga(1, 0, 0, 0, q=0))
        # 2 Standalone 3D epochs (+0.5 m)
        stream.extend(make_gga(2, base_lat + 0.5 / m_per_deg_lat, base_lon, base_alt + 0.4, q=1, hdop=1.5))
        stream.extend(make_gga(3, base_lat - 0.5 / m_per_deg_lat, base_lon, base_alt - 0.4, q=1, hdop=1.5))
        # 2 WAAS epochs (+0.15 m)
        stream.extend(make_gga(4, base_lat, base_lon + 0.15 / m_per_deg_lon, base_alt + 0.1, q=2, hdop=0.9))
        stream.extend(make_gga(5, base_lat, base_lon - 0.15 / m_per_deg_lon, base_alt - 0.1, q=2, hdop=0.9))
        # 2 RTK Float epochs (+0.05 m)
        stream.extend(make_gga(6, base_lat + 0.05 / m_per_deg_lat, base_lon + 0.03 / m_per_deg_lon, base_alt + 0.05, q=5, hdop=0.7))
        stream.extend(make_gga(7, base_lat - 0.05 / m_per_deg_lat, base_lon - 0.03 / m_per_deg_lon, base_alt - 0.05, q=5, hdop=0.7))
        # 12 RTK Fix epochs (~1.5 cm tight cluster)
        for i in range(12):
            ang = i * (2.0 * math.pi / 12.0)
            dn = 0.015 * math.cos(ang)
            de = 0.015 * math.sin(ang)
            du = 0.020 * math.sin(2 * ang)
            stream.extend(make_gga(
                8 + i,
                base_lat + dn / m_per_deg_lat,
                base_lon + de / m_per_deg_lon,
                base_alt + du,
                q=4, sats=16, hdop=0.55,
            ))

        os.write(self.master_fd, bytes(stream))
        time.sleep(0.25)

        code, raw = self.http_req('GET', '/api/status')
        self.assertEqual(code, 200)
        st = json.loads(raw)
        rs = st['rtk_scope']
        self.assertEqual(rs['epochs'], 20)
        self.assertEqual(rs['valid'], 18)
        self.assertEqual(rs['fix_counts'], [2, 2, 2, 2, 12])
        self.assertEqual(rs['transitions'], 4)
        self.assertFalse(rs['ref']['custom'])
        self.assertEqual(len(rs['pts']), 20)
        self.assertGreater(rs['cep50_m'], 0.005)
        self.assertLess(rs['cep50_m'], 0.08)
        self.assertGreaterEqual(rs['cep95_m'], rs['cep50_m'])
        self.assertGreater(rs['rms']['h2d_m'], 0.01)

        # Pin explicit reference 1.000 m south of base -> last.dn_m shifts by ~+1.0 m
        code, resp = self.http_req(
            'POST', '/api/control',
            json.dumps({'action': 'rtk_set_ref', 'lat': base_lat - 1.0 / m_per_deg_lat, 'lon': base_lon, 'alt': base_alt - 0.5}),
        )
        self.assertEqual(code, 200, resp)
        _, raw2 = self.http_req('GET', '/api/status')
        rs2 = json.loads(raw2)['rtk_scope']
        self.assertTrue(rs2['ref']['custom'])
        self.assertAlmostEqual(rs2['last']['dn_m'], 1.013, delta=0.04)
        self.assertAlmostEqual(rs2['last']['du_m'], 0.500, delta=0.05)

        # Invalid coordinates rejected
        c400, _ = self.http_req('POST', '/api/control', json.dumps({'action': 'rtk_set_ref', 'lat': 95.0, 'lon': 0.0}))
        self.assertEqual(c400, 400)

        # Reset baseline clears epochs & unpins ref
        code, _ = self.http_req('POST', '/api/control', json.dumps({'action': 'rtk_reset'}))
        self.assertEqual(code, 200)
        _, raw3 = self.http_req('GET', '/api/status')
        rs3 = json.loads(raw3)['rtk_scope']
        self.assertEqual(rs3['epochs'], 0)
        self.assertFalse(rs3['ref']['custom'])

    def test_continuous_rotation_nack_and_pairjam_heartbeat_no_spin_loop(self):
        """$PAIR001,392,3 NACK dwells & advances without spinning; $PAIRJAM,4 heartbeat is ignored; early $PAIRJAM,0 advances."""
        stop_ev = threading.Event()
        events = []  # list of (timestamp, cmd_id, band_or_none)

        def fault_responder():
            buf = ''
            while not stop_ev.is_set():
                r, _, _ = select.select([self.master_fd], [], [], 0.03)
                if not r:
                    continue
                try:
                    chunk = os.read(self.master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk.decode('ascii', errors='ignore')
                while '\n' in buf:
                    line, buf = buf.split('\n', 1)
                    line = line.strip()
                    if not (line.startswith('$PAIR') and '*' in line):
                        continue
                    body = line[1:line.index('*')]
                    parts = body[4:].split(',')
                    if not parts[0].isdigit():
                        continue
                    cid = int(parts[0])
                    now_t = time.monotonic()
                    if cid == 392 and len(parts) >= 2 and parts[1].isdigit():
                        b = int(parts[1])
                        events.append((now_t, 392, b))
                        if b == 0:
                            # Band 0: NACK (unsupported) -> must dwell and advance, never spin!
                            os.write(self.master_fd, nmea('PAIR001,392,3'))
                        elif b == 1:
                            # Band 1 (GLONASS G1): ACK + $PAIRJAM,4 heartbeats + stride-5 10 sweeps
                            os.write(self.master_fd, nmea('PAIR001,392,0'))
                            os.write(self.master_fd, build_pairjam_stream(
                                1, 1596022900, 1195425, 8334500, 3, 2800, 400, 5, True))
                        else:
                            # Band 2 (BeiDou B1I): ACK + $PAIRJAM,4 heartbeat + 1 chunk + early $PAIRJAM,0
                            os.write(self.master_fd, nmea('PAIR001,392,0'))
                            os.write(self.master_fd, nmea('PAIRJAM,4'))
                            os.write(self.master_fd, nmea('PAIRJAM,1,1,1558100800,10,599445,4092000,1'))
                            bins = ','.join(['400'] * 49)
                            os.write(self.master_fd, nmea(f'PAIRJAM,2,1,{bins}'))
                            os.write(self.master_fd, nmea('PAIRJAM,0'))
                    else:
                        events.append((now_t, cid, None))
                        os.write(self.master_fd, nmea(f'PAIR001,{cid},0'))

        t_pty = threading.Thread(target=fault_responder, daemon=True)
        t_pty.start()
        time.sleep(0.25)

        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                _, sraw = self.http_req('GET', '/api/status')
                if json.loads(sraw)['control']['pending_cmds'] == 0:
                    break
                time.sleep(0.05)

            events.clear()
            code, resp = self.http_req(
                'POST', '/api/control',
                json.dumps({'jam_continuous': True, 'jam_bands': [0, 1, 2], 'jam_dwell_ms': 450}),
            )
            self.assertEqual(code, 200, resp)

            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                b_seq = [b for _, cid, b in events if cid == 392]
                _, wraw = self.http_req('GET', '/api/waterfall')
                wf = json.loads(wraw)
                if len(b_seq) >= 3 and wf['bands']['1']['count'] >= 1 and wf['bands']['2']['count'] >= 1:
                    break
                time.sleep(0.05)

            # No $PAIR004 between bands while rotating continuously!
            self.assertFalse(any(cid == 4 for _, cid, _ in events), 'must not send PAIR004 between continuous bands')

            # Stop continuous rotation -> must send $PAIR004 to leave scan mode
            self.http_req('POST', '/api/control', json.dumps({'jam_continuous': False}))
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if any(cid == 4 for _, cid, _ in events):
                    break
                time.sleep(0.05)

            p392 = [(ts, b) for ts, cid, b in events if cid == 392]
            self.assertGreaterEqual(len(p392), 3, f'expected bands 0->1->2, got {p392}')
            self.assertLessEqual(len(p392), 6, f'spin loop detected: {len(p392)} PAIR392 cmds')
            self.assertEqual([b for _, b in p392[:3]], [0, 1, 2])
            self.assertGreaterEqual(p392[1][0] - p392[0][0], 0.35)
            self.assertGreaterEqual(p392[2][0] - p392[1][0], 0.35)
            self.assertTrue(any(cid == 4 for _, cid, _ in events), 'stopping continuous mode must send PAIR004')
            _, wraw = self.http_req('GET', '/api/waterfall')
            wf = json.loads(wraw)
            self.assertEqual(wf['bands']['1']['count'], 1)
            self.assertGreater(wf['bands']['1']['sweeps'][0]['peak_db'], 15.0)
            self.assertEqual(wf['bands']['2']['count'], 1)
        finally:
            stop_ev.set()
            t_pty.join(timeout=2.0)

    def test_direct_rotation_ignores_trailing_in_flight_pairjam_chunks(self):
        """Stale post-sweep-10 $PAIRJAM,2 & $PAIRJAM,0 chunks arriving after $PAIR392 and before $PAIRJAM,1 must not skip or poison the next band."""
        stop_ev = threading.Event()
        events = []

        def trailing_chunk_lines(seqs, spike_val):
            out = bytearray()
            for seq in seqs:
                bins = [spike_val] * 49
                out.extend(nmea(f'PAIRJAM,2,{seq},' + ','.join(str(v) for v in bins)))
            return bytes(out)

        def responder():
            buf = ''
            while not stop_ev.is_set():
                r, _, _ = select.select([self.master_fd], [], [], 0.03)
                if not r:
                    continue
                try:
                    chunk = os.read(self.master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk.decode('ascii', errors='ignore')
                while '\n' in buf:
                    line, buf = buf.split('\n', 1)
                    line = line.strip()
                    if not (line.startswith('$PAIR') and '*' in line):
                        continue
                    body = line[1:line.index('*')]
                    parts = body[4:].split(',')
                    if not parts[0].isdigit():
                        continue
                    cid = int(parts[0])
                    if cid == 392 and len(parts) >= 2 and parts[1].isdigit():
                        b = int(parts[1])
                        events.append((392, b))
                        os.write(self.master_fd, nmea('PAIR001,392,0'))
                        if b == 0:
                            # Band 0 (GPS L1): ~20.0 dB peak (4000 / 400)
                            os.write(self.master_fd, build_pairjam_stream(
                                0, 1573369900, 410025, 2046000, 4, 4000, 400, 10, False))
                        elif b == 1:
                            # Inject stale in-flight Band 0 chunks (seq=101..105, huge spike 12000) + stale PAIRJAM,0
                            # AFTER $PAIR392,1 was received and BEFORE Band 1's $PAIRJAM,1!
                            os.write(self.master_fd, trailing_chunk_lines(range(101, 106), 12000))
                            os.write(self.master_fd, nmea('PAIRJAM,0'))
                            # Now emit real Band 1 (GLONASS G1, stride 5): ~15.6 dB peak (2400 / 400)
                            os.write(self.master_fd, build_pairjam_stream(
                                1, 1596022900, 1195425, 8334500, 7, 2400, 400, 5, True))
                        else:
                            # Inject stale in-flight Band 1 GLONASS chunks (seq=51..65, huge spike 9999) + stale PAIRJAM,0
                            # AFTER $PAIR392,2 was received and BEFORE Band 2's $PAIRJAM,1!
                            os.write(self.master_fd, trailing_chunk_lines(range(51, 66), 9999))
                            os.write(self.master_fd, nmea('PAIRJAM,0'))
                            # Now emit real Band 2 (BeiDou B1I, stride 10): ~9.5 dB peak (1200 / 400)
                            os.write(self.master_fd, build_pairjam_stream(
                                2, 1558100800, 599445, 4092000, 6, 1200, 400, 10, True))
                    else:
                        events.append((cid, None))
                        os.write(self.master_fd, nmea(f'PAIR001,{cid},0'))

        t_pty = threading.Thread(target=responder, daemon=True)
        t_pty.start()
        time.sleep(0.25)

        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                _, sraw = self.http_req('GET', '/api/status')
                if json.loads(sraw)['control']['pending_cmds'] == 0:
                    break
                time.sleep(0.05)

            events.clear()
            code, resp = self.http_req(
                'POST', '/api/control',
                json.dumps({'jam_continuous': True, 'jam_bands': [0, 1, 2], 'jam_dwell_ms': 250}),
            )
            self.assertEqual(code, 200, resp)

            deadline = time.monotonic() + 5.0
            wf = None
            while time.monotonic() < deadline:
                _, wraw = self.http_req('GET', '/api/waterfall')
                wf = json.loads(wraw)
                if all(wf['bands'][str(b)]['count'] >= 1 for b in (0, 1, 2)):
                    break
                time.sleep(0.05)

            self.assertIsNotNone(wf)
            self.assertFalse(any(cid == 4 for cid, _ in events), 'must not send PAIR004 between continuous bands')

            # Stop continuous rotation cleanly
            self.http_req('POST', '/api/control', json.dumps({'jam_continuous': False}))
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if any(cid == 4 for cid, _ in events):
                    break
                time.sleep(0.05)
            self.assertTrue(any(cid == 4 for cid, _ in events))

            # Verify every band completed with its OWN start_hz and unpoisoned peak_db!
            b0 = wf['bands']['0']['sweeps'][0]
            b1 = wf['bands']['1']['sweeps'][0]
            b2 = wf['bands']['2']['sweeps'][0]
            self.assertEqual(b0['start_hz'], 1573369900)
            self.assertGreaterEqual(b0['peak_db'], 19.0)
            self.assertLessEqual(b0['peak_db'], 21.0)
            self.assertEqual(b1['start_hz'], 1596022900)
            self.assertGreaterEqual(b1['peak_db'], 14.5)
            self.assertLessEqual(b1['peak_db'], 16.5)
            self.assertEqual(b2['start_hz'], 1558100800)
            self.assertGreaterEqual(b2['peak_db'], 8.5)
            self.assertLessEqual(b2['peak_db'], 10.5)
        finally:
            stop_ev.set()
            t_pty.join(timeout=2.0)

    def test_rx_burst_sync_tx_kick_debounce_and_pair392_fail_fast(self):
        """UART RX after >=80 ms silence immediately kicks queued $PAIR (debounced within 60 ms), and un-ACKed $PAIR392 fails fast (<14 s vs 25 s)."""
        stop_ev = threading.Event()
        events = []  # (monotonic_ts, cmd_id, band_or_none)
        band0_first = threading.Event()
        band1_seen = threading.Event()
        lock = threading.Lock()

        def responder():
            buf = ''
            while not stop_ev.is_set():
                r, _, _ = select.select([self.master_fd], [], [], 0.01)
                if not r:
                    continue
                try:
                    chunk = os.read(self.master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                now_t = time.monotonic()
                buf += chunk.decode('ascii', errors='ignore')
                while '\n' in buf:
                    line, buf = buf.split('\n', 1)
                    line = line.strip()
                    if not (line.startswith('$PAIR') and '*' in line):
                        continue
                    body = line[1:line.index('*')]
                    parts = body[4:].split(',')
                    if not parts[0].isdigit():
                        continue
                    cid = int(parts[0])
                    if cid == 392 and len(parts) >= 2 and parts[1].isdigit():
                        b = int(parts[1])
                        with lock:
                            events.append((now_t, 392, b))
                        if b == 0:
                            # Simulate sleeping/unreachable Band 0 (never ACK $PAIR392,0)
                            band0_first.set()
                        elif b == 1:
                            band1_seen.set()
                            os.write(self.master_fd, nmea('PAIR001,392,0'))
                            os.write(self.master_fd, build_pairjam_stream(
                                1, 1596022900, 1195425, 8334500, 7, 2400, 400, 5, True))
                    else:
                        with lock:
                            events.append((now_t, cid, None))
                        os.write(self.master_fd, nmea(f'PAIR001,{cid},0'))

        t_pty = threading.Thread(target=responder, daemon=True)
        t_pty.start()
        time.sleep(0.25)

        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                _, sraw = self.http_req('GET', '/api/status')
                if json.loads(sraw)['control']['pending_cmds'] == 0:
                    break
                time.sleep(0.05)

            # Establish initial UART RX timestamp, then wait >80 ms of UART silence
            os.write(self.master_fd, nmea('GNGGA,000001.00,0000.0000,N,00000.0000,E,0,00,99.9,0.0,M,0.0,M,,'))
            time.sleep(0.11)

            with lock:
                events.clear()
            code, resp = self.http_req(
                'POST', '/api/control',
                json.dumps({'jam_continuous': True, 'jam_bands': [0, 1], 'jam_dwell_ms': 200}),
            )
            self.assertEqual(code, 200, resp)
            self.assertTrue(band0_first.wait(timeout=2.0), 'initial PAIR392,0 not transmitted')

            with lock:
                t0 = [ts for ts, cid, b in events if cid == 392 and b == 0][0]

            # Wait 55 ms (still well before 180 ms poll retry!), then inject a 2-chunk 1 Hz wake burst
            time.sleep(0.055)
            t_burst = time.monotonic()
            os.write(self.master_fd, nmea('GNGGA,000002.00,0000.0000,N,00000.0000,E,0,00,99.9,0.0,M,0.0,M,,'))
            time.sleep(0.015)
            os.write(self.master_fd, nmea('GNRMC,000002.00,V,,,,,,,010126,,,N,V'))
            time.sleep(0.065)

            with lock:
                kicks = [ts for ts, cid, b in events
                         if cid == 392 and b == 0 and (t_burst - 0.005) <= ts <= (t_burst + 0.080)]
            self.assertEqual(
                len(kicks), 1,
                f'expected exactly 1 debounced RX-synced TX kick on wake burst, got {len(kicks)} ({kicks})',
            )
            self.assertLess(kicks[0] - t_burst, 0.055, 'RX-synced kick did not fire immediately on wake burst')

            # Part (b): un-ACKed $PAIR392,0 must fail fast around ~9.5 s (well before 25 s timeout) and advance to Band 1
            self.assertTrue(band1_seen.wait(timeout=14.0), 'PAIR392,0 hung instead of failing fast to Band 1')
            with lock:
                b0_txs = [ts for ts, cid, b in events if cid == 392 and b == 0]
                b1_txs = [ts for ts, cid, b in events if cid == 392 and b == 1]
            elapsed_to_b1 = b1_txs[0] - t0
            self.assertGreaterEqual(elapsed_to_b1, 7.5, f'PAIR392,0 gave up too early ({elapsed_to_b1:.2f}s)')
            self.assertLess(elapsed_to_b1, 13.5, f'PAIR392,0 did not fail fast ({elapsed_to_b1:.2f}s)')
            self.assertGreaterEqual(len(b0_txs), 10)

            # Band 1 must complete cleanly after fail-fast advance
            deadline = time.monotonic() + 3.0
            wf = None
            while time.monotonic() < deadline:
                _, wraw = self.http_req('GET', '/api/waterfall')
                wf = json.loads(wraw)
                if wf['bands']['1']['count'] >= 1:
                    break
                time.sleep(0.05)
            self.assertIsNotNone(wf)
            self.assertEqual(wf['bands']['0']['count'], 0)
            self.assertGreaterEqual(wf['bands']['1']['count'], 1)
            self.assertEqual(wf['bands']['1']['sweeps'][0]['start_hz'], 1596022900)

            self.http_req('POST', '/api/control', json.dumps({'jam_continuous': False}))
        finally:
            stop_ev.set()
            t_pty.join(timeout=2.0)


class GpsParserAsanUbsanTests(unittest.TestCase):
    def test_c_parser_waterfall_and_rtk_ring_asan_ubsan(self):
        if not shutil.which('gcc'):
            self.skipTest('gcc not available')
        harness = r"""
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "gpsd.h"

static int g_wf_cb_calls = 0;
static void on_wf(void *ctx, int band, const struct wf_sweep *sw)
{
    (void)ctx;
    assert(band >= 0 && band < GPSD_WF_BANDS);
    assert(sw != NULL && sw->seq > 0);
    g_wf_cb_calls++;
}

static void feed_nmea_str(struct gnss_state *st, const char *body, uint64_t t)
{
    uint8_t cs = 0;
    for (const char *p = body; *p; p++) cs ^= (uint8_t)*p;
    char line[300];
    int n = snprintf(line, sizeof(line), "$%s*%02X\r\n", body, cs);
    assert(n > 0 && n < (int)sizeof(line));
    gnss_feed(st, (const uint8_t *)line, (size_t)n, t);
}

int main(void)
{
    struct gnss_state st;
    gnss_init(&st);
    st.on_wf_sweep = on_wf;
    assert(st.jam_continuous == 0);
    assert(st.jam_band_count == 3);

    /* 1. Push 80 sweeps (> GPSD_WF_DEPTH=64) across 3 bands & verify ring cap + quantization */
    for (int i = 0; i < 80; i++) {
        int b = i % 3;
        st.jam_band = b;
        st.jam_start_hz = (b == 0) ? 1573369900ULL : (b == 1) ? 1600000000ULL : 1559050000ULL;
        st.jam_step_hz = 410025;
        st.jam_bw_hz = 2046000;
        st.jam_sweeps_total = 10;
        st.jam_sweeps_done = 10;
        st.jam_floor = 400;
        st.jam_peak = (uint16_t)(400 + (i + 1) * 40);
        st.jam_peak_db = 20.0 * log10((double)st.jam_peak / 400.0);
        st.jam_peak_mhz = (double)st.jam_start_hz / 1e6 + 2.0;
        st.jam_bin_count = GPSD_JAM_BINS;
        for (int k = 0; k < GPSD_JAM_BINS; k++)
            st.jam_bins[k] = (k == 100) ? st.jam_peak : 400;
        st.jam_recorded = 0;
        gnss_record_waterfall(&st, (uint64_t)(1000 + i * 100));
        /* Duplicate call with jam_recorded==1 must be a no-op */
        gnss_record_waterfall(&st, (uint64_t)(1000 + i * 100));
    }
    assert(g_wf_cb_calls == 80);
    assert(st.wf_seq == 80);
    for (int b = 0; b < 3; b++)
        assert(st.wf[b].count > 20 && st.wf[b].count <= GPSD_WF_DEPTH);

    /* Push 70 more on band 0 to force wraparound past 64 */
    for (int i = 0; i < 70; i++) {
        st.jam_band = 0;
        st.jam_recorded = 0;
        gnss_record_waterfall(&st, (uint64_t)(20000 + i * 100));
    }
    assert(st.wf[0].count == GPSD_WF_DEPTH);
    uint8_t q = wf_db_to_q(18.5);
    assert(fabsf(wf_q_to_db(q) - 18.5f) <= 0.15f);

    /* 2. Push 300 GGA epochs (> GPSD_RTK_HIST=240) and verify wraparound + exact stats */
    for (int i = 0; i < 300; i++) {
        char body[160];
        int qfix = (i % 50 == 0) ? 0 : (i < 150 ? 2 : 4);
        if (qfix == 0) {
            snprintf(body, sizeof(body), "GNGGA,1200%02d.000,,,,,0,00,99.9,,M,,M,,", i % 60);
        } else {
            double off_min = ((i % 2) ? 0.000010 : -0.000010); /* ~1.85 cm N */
            snprintf(body, sizeof(body),
                     "GNGGA,1200%02d.000,37%09.6f,N,12200.000000,W,%d,14,0.65,%.3f,M,-29.0,M,,",
                     i % 60, 0.001000 + off_min, qfix, 100.0 + ((i % 2) ? 0.02 : -0.02));
        }
        feed_nmea_str(&st, body, (uint64_t)(1000 + i * 1000));
    }
    struct rtk_stats rs;
    gnss_compute_rtk_stats(&st, &rs);
    assert(rs.total_epochs == GPSD_RTK_HIST);
    assert(rs.valid_epochs > 200);
    assert(rs.cep50_m > 0.005 && rs.cep50_m < 0.05);
    assert(rs.cep95_m >= rs.cep50_m);
    assert(rs.rms_u_m > 0.01 && rs.rms_u_m < 0.04);
    assert(rs.transitions > 0);

    gnss_clear_waterfall(&st);
    assert(st.wf_seq == 0 && st.wf[0].count == 0);
    gnss_reset_survey(&st);
    gnss_compute_rtk_stats(&st, &rs);
    assert(rs.total_epochs == 0 && rs.valid_epochs == 0);

    printf("ASAN_GPS_WF_RTK_OK cep50=%.4f cep95=%.4f\n", rs.cep50_m, rs.cep95_m);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'check_gps.c'
            exe = Path(td) / 'check_gps'
            src.write_text(harness, encoding='utf-8')
            cmd = [
                'gcc', '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                f'-I{GPS_DIR / "src"}',
                str(src),
                str(GPS_DIR / 'src' / 'parser.c'),
                '-lm', '-o', str(exe),
            ]
            subprocess.run(cmd, check=True)
            res = subprocess.run([str(exe)], capture_output=True, text=True, check=True, timeout=30)
            self.assertIn('ASAN_GPS_WF_RTK_OK', res.stdout)


if __name__ == '__main__':
    unittest.main()
