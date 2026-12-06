# SPDX-License-Identifier: MIT
"""Tests for T1-11 Per-Band Absolute dBm Calibration Profiles (cal.json + Wizard).

Covers:
  1. ASAN+UBSAN C unit harness (`tests/cal_check.c` + `services/common/src/cal.c`).
  2. Cross-check C (`cal.c`) vs Python (`host/w1700k/cal.py`) exact & nearest-rung
     interpolation agreement to < 1e-4 dB (and identical exact-rung flags).
  3. Python strict validation (malformed JSON, NaN/Inf, out-of-range offsets, > 64 KiB,
     missing defaults graceful fallback).
  4. Guided calibration wizard (`tools/rfbench/calibrate.py`) end-to-end `--simulate`,
     `--verify`, `--validate`, clipping & monotonicity warnings.
  5. Live `w1700k-specd --demo --cal <tmp>` verifying `/api/status` (`calibrated`,
     `cal_loaded`, `cal_path`, `unit`), shifted dBm SSE bins (both JSON & b64), AGC
     honest fallback (`calibrated: false, unit: "dBFS"`), dynamic manual gain rung
     switching, malformed `--cal` graceful fallback, and SPA UI hygiene (`node --check`,
     zero `innerHTML`, zero external CDNs).
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'host'))

from w1700k.cal import (                                  # noqa: E402
    CAL_MAX_FILE_BYTES,
    CalError,
    CalibrationProfile,
)

SPEC_BIN = ROOT / 'services/spectrum/build/host/w1700k-specd'
SPEC_HTML = ROOT / 'services/spectrum/web/index.html'
CALIBRATE_PY = ROOT / 'tools/rfbench/calibrate.py'
CAL_CHECK_SRC = ROOT / 'tests/cal_check.c'
CAL_C_SRC = ROOT / 'services/common/src/cal.c'
COMMON_SRC = ROOT / 'services/common/src'


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def http_json(url: str, method: str = 'GET', payload: dict | None = None):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {'Content-Type': 'application/json'} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def read_first_sse_frame(url: str, band: int = 0, expect_cal: bool | None = None,
                         timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    with urllib.request.urlopen(url, timeout=5) as resp:
        while time.monotonic() < deadline:
            line = resp.readline().decode(errors='replace').strip()
            if not line.startswith('data: '):
                continue
            fr = json.loads(line[6:])
            if fr.get('band') != band:
                continue
            if expect_cal is not None and bool(fr.get('calibrated')) != expect_cal:
                continue
            return fr
    raise AssertionError(f'no matching SSE frame from {url} (band={band}, expect_cal={expect_cal})')


class CalibrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix='w1700k-cal-bin-')
        cls.cal_check_bin = Path(cls._td.name) / 'cal_check'
        subprocess.check_call([
            'gcc', '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
            '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
            f'-I{COMMON_SRC}',
            str(CAL_CHECK_SRC), str(CAL_C_SRC),
            '-lm', '-o', str(cls.cal_check_bin),
        ])
        if not SPEC_BIN.is_file():
            subprocess.check_call(['uv', 'run', str(ROOT / 'services/spectrum/build.py'), 'host'])

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def test_c_asan_ubsan_unit_harness(self):
        out = subprocess.check_output([str(self.cal_check_bin)], text=True)
        self.assertIn('cal_check: ALL PASS', out)

    def test_c_and_python_exact_agreement(self):
        with tempfile.TemporaryDirectory() as td:
            cal_path = Path(td) / 'cal.json'
            subprocess.check_call([
                sys.executable, str(CALIBRATE_PY),
                '--simulate', '--ref-dbm', '-40', '--bands', '0,1,2',
                '--rungs', '4,9;2,9;0,5', '--out', str(cal_path), '--verify',
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            prof = CalibrationProfile.load_file(cal_path)
            self.assertTrue(prof.calibrated)

            # Query exact rungs, uncalibrated rungs (fallback), exact freqs, interpolated midpoints, and edge clamps
            queries = [
                (0, 2380.0, 4, 9), (0, 2412.0, 4, 9), (0, 2427.5, 4, 9), (0, 2472.0, 4, 9), (0, 2510.0, 4, 9),
                (0, 2442.0, 3, 9), (0, 2442.0, 1, 7), (0, 2442.0, 0, 5), (0, 2450.0, 0, 0),
                (1, 5150.0, 4, 9), (1, 5340.0, 2, 9), (1, 5662.5, 3, 8), (1, 5895.0, 0, 5),
                (2, 5925.0, 4, 9), (2, 6240.0, 2, 9), (2, 6780.0, 1, 9), (2, 7125.0, 0, 3),
            ]
            for band, freq, lna, lpf in queries:
                py_res = prof.lookup(band, freq, lna, lpf, allow_fallback=True)
                self.assertIsNotNone(py_res)
                py_off, py_exact = py_res

                c_out = subprocess.check_output(
                    [str(self.cal_check_bin), 'eval', str(cal_path),
                     str(band), f'{freq:.6f}', str(lna), str(lpf)],
                    text=True,
                ).strip()
                parts = c_out.split()
                self.assertEqual(parts[0], 'OK', c_out)
                c_off = float(parts[1])
                c_exact = bool(int(parts[2]))
                self.assertEqual(c_exact, py_exact, f'exact flag mismatch on {(band, freq, lna, lpf)}')
                self.assertLess(abs(c_off - py_off), 1e-4,
                                f'C ({c_off}) vs Python ({py_off}) mismatch on {(band, freq, lna, lpf)}')

    def test_python_validation_and_search_order(self):
        for bad in (
            '',
            '{}',
            '{"version": 1, "bands": {}}',
            '{"version": 2, "bands": {"0": [{"freq_mhz": 2442, "lna": 4, "lpf": 9, "dbfs_to_dbm": -12}]}}',
            '{"version": 1, "bands": {"0": [{"freq_mhz": 2442, "lna": 4, "lpf": 9, "dbfs_to_dbm": NaN}]}}',
            '{"version": 1, "bands": {"0": [{"freq_mhz": 2442, "lna": 4, "lpf": 9, "dbfs_to_dbm": Infinity}]}}',
            '{"version": 1, "bands": {"0": [{"freq_mhz": 2442, "lna": 4, "lpf": 9, "dbfs_to_dbm": -151.0}]}}',
            '{"version": 1, "bands": {"0": [{"freq_mhz": 2442, "lna": 4, "lpf": 9, "dbfs_to_dbm": 51.0}]}}',
            '{"version": 1, "bands": {"0": [{"freq_mhz": 2442, "lna": true, "lpf": 9, "dbfs_to_dbm": -12}]}}',
            '{"version": 1, "bands": {"3": [{"freq_mhz": 2442, "lna": 4, "lpf": 9, "dbfs_to_dbm": -12}]}}',
            '{"version": 1, "bands": {"0": [{"freq_mhz": 2442, "lna": 4, "lpf": 9, "dbfs_to_dbm": -12}, '
            '{"freq_mhz": 2442, "lna": 4, "lpf": 9, "dbfs_to_dbm": -11}]}}',
        ):
            with self.subTest(bad=bad[:60]):
                with self.assertRaises(CalError):
                    CalibrationProfile.from_json(bad)

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            miss = tdp / 'missing.json'
            empty = CalibrationProfile.load_default(explicit_path=None, env_path='',
                                                    etc_path=miss, run_path=miss)
            self.assertFalse(empty.calibrated)
            self.assertIsNone(empty.dbfs_to_dbm_offset(0, 2442.0, 4, 9))

            big = tdp / 'big.json'
            big.write_bytes(b' ' * (CAL_MAX_FILE_BYTES + 1))
            with self.assertRaises(CalError):
                CalibrationProfile.load_file(big)

    def test_calibrate_wizard_simulate_validate_and_warnings(self):
        with tempfile.TemporaryDirectory() as td:
            cal_path = Path(td) / 'sim_cal.json'
            res = subprocess.run(
                [sys.executable, str(CALIBRATE_PY),
                 '--simulate', '--ref-dbm', '-40', '--bands', '0,1,2',
                 '--out', str(cal_path), '--verify', '--strict'],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn('VERIFY PASS', res.stdout)
            self.assertTrue(cal_path.is_file())
            self.assertLessEqual(cal_path.stat().st_size, CAL_MAX_FILE_BYTES)

            # Validate the generated file strictly
            val = subprocess.run(
                [sys.executable, str(CALIBRATE_PY), '--validate', str(cal_path), '--strict'],
                capture_output=True, text=True,
            )
            self.assertEqual(val.returncode, 0, val.stderr)
            self.assertIn('VALID:', val.stdout)

            # Overdriven ref power triggers ADC clipping warning & fails --strict
            clip_path = Path(td) / 'clip.json'
            clip = subprocess.run(
                [sys.executable, str(CALIBRATE_PY),
                 '--simulate', '--ref-dbm', '0', '--bands', '0', '--rungs', '4,9;0,5',
                 '--out', str(clip_path), '--strict'],
                capture_output=True, text=True,
            )
            self.assertNotEqual(clip.returncode, 0)
            self.assertIn('saturation/clipping', clip.stderr)

            # Non-monotonic calibration file triggers warning and fails --validate --strict
            nonmono = Path(td) / 'nonmono.json'
            nonmono.write_text(json.dumps({
                'version': 1,
                'bands': {
                    '0': [
                        {'freq_mhz': 2442.0, 'lna': 4, 'lpf': 9, 'dbfs_to_dbm': -10.0},
                        {'freq_mhz': 2442.0, 'lna': 2, 'lpf': 9, 'dbfs_to_dbm': -15.0},
                    ],
                },
            }))
            nm_strict = subprocess.run(
                [sys.executable, str(CALIBRATE_PY), '--validate', str(nonmono), '--strict'],
                capture_output=True, text=True,
            )
            self.assertNotEqual(nm_strict.returncode, 0)
            self.assertIn('non-monotonic', nm_strict.stderr)

    def test_live_specd_demo_calibration_and_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            cal_path = Path(td) / 'cal.json'
            cal_obj = {
                'version': 1,
                'bands': {
                    '0': [
                        {'freq_mhz': 2400.0, 'lna': 4, 'lpf': 9, 'dbfs_to_dbm': -18.5},
                        {'freq_mhz': 2496.0, 'lna': 4, 'lpf': 9, 'dbfs_to_dbm': -18.5},
                        {'freq_mhz': 2400.0, 'lna': 0, 'lpf': 5, 'dbfs_to_dbm': 11.5},
                        {'freq_mhz': 2496.0, 'lna': 0, 'lpf': 5, 'dbfs_to_dbm': 11.5},
                    ],
                    '1': [
                        {'freq_mhz': 5150.0, 'lna': 4, 'lpf': 9, 'dbfs_to_dbm': -15.0},
                        {'freq_mhz': 5895.0, 'lna': 4, 'lpf': 9, 'dbfs_to_dbm': -15.0},
                    ],
                },
            }
            cal_path.write_text(json.dumps(cal_obj))

            env = dict(os.environ)
            env.pop('W1700K_CAL_PATH', None)

            # 1. Baseline uncalibrated --demo --gain 4,9
            p_raw = free_port()
            proc_raw = subprocess.Popen(
                [str(SPEC_BIN), '--demo', '--listen', '127.0.0.1', '--port', str(p_raw),
                 '--bands', '2g4', '--rate', '15', '--gain', '4,9'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            try:
                base_raw = f'http://127.0.0.1:{p_raw}'
                st_raw = None
                for _ in range(40):
                    try:
                        c, st_raw = http_json(base_raw + '/api/status')
                        if c == 200:
                            break
                    except Exception:
                        time.sleep(0.05)
                self.assertIsNotNone(st_raw)
                self.assertFalse(st_raw['calibrated'])
                self.assertFalse(st_raw['cal_loaded'])
                self.assertEqual(st_raw['cal_path'], '')
                self.assertEqual(st_raw['unit'], 'dBFS')

                fr_raw = read_first_sse_frame(base_raw + '/events', band=0, expect_cal=False)
                self.assertFalse(fr_raw['calibrated'])
                self.assertEqual(fr_raw['unit'], 'dBFS')
            finally:
                proc_raw.terminate()
                proc_raw.wait(timeout=5)
                proc_raw.stdout.close()
                proc_raw.stderr.close()

            # 2. Calibrated --demo --cal <cal_path> (no --gain -> defaults to fixed 4,9)
            p_cal = free_port()
            proc_cal = subprocess.Popen(
                [str(SPEC_BIN), '--demo', '--listen', '127.0.0.1', '--port', str(p_cal),
                 '--bands', '2g4', '--rate', '15', '--cal', str(cal_path)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            try:
                base_cal = f'http://127.0.0.1:{p_cal}'
                st_cal = None
                for _ in range(40):
                    try:
                        c, st_cal = http_json(base_cal + '/api/status')
                        if c == 200:
                            break
                    except Exception:
                        time.sleep(0.05)
                self.assertIsNotNone(st_cal)
                self.assertTrue(st_cal['calibrated'])
                self.assertTrue(st_cal['cal_loaded'])
                self.assertEqual(st_cal['cal_path'], str(cal_path))
                self.assertEqual(st_cal['unit'], 'dBm')
                self.assertEqual(st_cal['config']['gain'], '4,9')
                self.assertAlmostEqual(st_cal['bands'][0]['cal_offset_db'], -18.5, places=2)
                self.assertTrue(st_cal['bands'][0]['cal_exact'])

                fr_cal = read_first_sse_frame(base_cal + '/events?fmt=b64', band=0, expect_cal=True)
                self.assertTrue(fr_cal['calibrated'])
                self.assertEqual(fr_cal['unit'], 'dBm')
                raw_q = base64.b64decode(fr_cal['b64'])
                self.assertEqual(len(raw_q), fr_cal['bins'])
                # Verify bins & noise floor shifted cleanly by ~-18.5 dB relative to raw dBFS
                self.assertAlmostEqual(fr_cal['floor_db'] - fr_raw['floor_db'], -18.5, delta=2.5)
                self.assertAlmostEqual(fr_cal['peak_db'] - fr_raw['peak_db'], -18.5, delta=3.5)

                # Switch to AGC -> honest uncalibrated dBFS while cal_loaded stays True
                c, _ = http_json(base_cal + '/api/control', 'POST', {'gain': 'agc'})
                self.assertEqual(c, 200)
                _, st_agc = http_json(base_cal + '/api/status')
                self.assertTrue(st_agc['cal_loaded'])
                self.assertFalse(st_agc['calibrated'])
                self.assertEqual(st_agc['unit'], 'dBFS')

                # Switch to (0,5) + perf=3 (pipelined multi-core worker path) -> calibrated dBm with +11.5 dB offset
                c, _ = http_json(base_cal + '/api/control', 'POST', {'gain': '0,5', 'perf': 3})
                self.assertEqual(c, 200)
                _, st_low = http_json(base_cal + '/api/status')
                self.assertTrue(st_low['calibrated'])
                self.assertEqual(st_low['unit'], 'dBm')
                self.assertEqual(st_low['config']['perf'], 3)
                self.assertAlmostEqual(st_low['bands'][0]['cal_offset_db'], 11.5, places=2)
                fr_low = read_first_sse_frame(base_cal + '/events', band=0, expect_cal=True)
                self.assertTrue(fr_low['calibrated'])
                self.assertEqual(fr_low['unit'], 'dBm')
                self.assertEqual(fr_low['bins'], 308)
            finally:
                proc_cal.terminate()
                proc_cal.wait(timeout=5)
                proc_cal.stdout.close()
                proc_cal.stderr.close()

            # 3. Malformed --cal falls back cleanly without crashing
            bad_path = Path(td) / 'bad.json'
            bad_path.write_text('{not valid json')
            p_bad = free_port()
            proc_bad = subprocess.Popen(
                [str(SPEC_BIN), '--demo', '--listen', '127.0.0.1', '--port', str(p_bad),
                 '--bands', '2g4', '--cal', str(bad_path)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            try:
                base_bad = f'http://127.0.0.1:{p_bad}'
                st_bad = None
                for _ in range(40):
                    try:
                        c, st_bad = http_json(base_bad + '/api/status')
                        if c == 200:
                            break
                    except Exception:
                        time.sleep(0.05)
                self.assertIsNotNone(st_bad)
                self.assertFalse(st_bad['calibrated'])
                self.assertFalse(st_bad['cal_loaded'])
                self.assertEqual(st_bad['unit'], 'dBFS')
            finally:
                proc_bad.terminate()
                proc_bad.wait(timeout=5)
                proc_bad.stdout.close()
                proc_bad.stderr.close()

    def test_spectrum_spa_cal_ui_hygiene(self):
        html = SPEC_HTML.read_text(encoding='utf-8')
        self.assertIn('id="calPill"', html)
        self.assertIn('dBm (cal)', html)
        self.assertNotIn('innerHTML', html)
        self.assertNotRegex(html, r'https?://')
        scripts = re.findall(r'<script>([\s\S]*?)</script>', html)
        self.assertEqual(len(scripts), 1)
        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as tf:
            tf.write(scripts[0])
            js_path = Path(tf.name)
        try:
            subprocess.check_call(['node', '--check', str(js_path)])
            node_regression = r"""
const fs = require('fs');
const assert = require('assert');
const src = fs.readFileSync(process.argv[1], 'utf8');
function extractFn(name) {
  let idx = src.indexOf('async function ' + name + '(');
  if (idx < 0) idx = src.indexOf('function ' + name + '(');
  if (idx < 0) throw new Error('missing ' + name);
  let depth = 0, i = src.indexOf('{', idx), start = idx;
  for (; i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}') { depth--; if (depth === 0) return src.slice(start, i + 1); }
  }
  throw new Error('unbalanced ' + name);
}
const mockEls = {};
function $(id) {
  if (!mockEls[id]) {
    mockEls[id] = {
      value: '', textContent: '', className: '', title: '',
      classList: { toggle() {}, add() {}, remove() {} },
    };
  }
  return mockEls[id];
}
const WF_ROWS = 196;
let perfDragging = false, lastSweepMs = 0, lastFftN = 256;
let fpsWinCount = 0, fpsWinT0 = 0, liveFps = 0;
let state = {
  bands_mask: 1, perf: 1, fft_n: 256, rate_hz: 5, avg_blocks: 2, gain: 'agc', paused: false,
  showPeak: true, showCh: true, palette: 'sdrsharp',
  minDb: -80, maxDb: -15, autoScale: false,
  calibrated: false, cal_loaded: false, cal_path: '', unit: 'dBFS'
};
const views = [0, 1, 2].map((b) => ({
  meta: { band: b, bit: 1 << b },
  wfCv: { width: 4 },
  wfCtx: { fillStyle: '', fillRect() {}, createImageData(n) { return { data: new Uint8Array(n * 4) }; } },
  wfRowImg: null,
  wfPending: [],
  qBuf: new Uint8Array(16),
  cur: null, smooth: null, peak: null,
  calibrated: false, unit: 'dBFS',
  gridKey: 'init',
  lastFloor: -95, lastPeak: -30, lastOcc: 0, lastMs: 0, lastBins: 4, lastFft: 256, dirty: false,
}));
let fetchPayload = null;
async function fetch() { return { json: async () => fetchPayload }; }
function renderPerfUi() {}
function syncBandCards() {}
function drawSpectrum() {}
function schedulePaint() {}
function showErr() {}
function renderCalUi() {}
const performance = { now: () => 1000 };
const api = new Function(
  '$', 'WF_ROWS', 'state', 'views', 'fetch', 'renderPerfUi', 'syncBandCards',
  'drawSpectrum', 'schedulePaint', 'showErr', 'renderCalUi', 'performance',
  'let perfDragging=false, lastSweepMs=0, lastFftN=256, fpsWinCount=0, fpsWinT0=0, liveFps=0;\n' +
  extractFn('decodeBins') + '\n' +
  extractFn('ingestFrame') + '\n' +
  extractFn('pollStatus') + '\n' +
  'return { ingestFrame, pollStatus };'
)($, WF_ROWS, state, views, fetch, renderPerfUi, syncBandCards,
  drawSpectrum, schedulePaint, showErr, renderCalUi, performance);

(async () => {
  // 1. Initial uncalibrated dBFS frame
  api.ingestFrame({
    band: 0, min_db: -120.0, step_db: 0.5, calibrated: false, unit: 'dBFS',
    peak_db: -30.0, floor_db: -90.0, occ_pct: 10.0, sweep_ms: 5.0, fft_n: 256,
    q: [60, 80, 180, 70],
  });
  assert.strictEqual(views[0].cur.length, 4);
  assert.strictEqual(views[0].smooth.length, 4);
  assert.strictEqual(views[0].peak.length, 4);
  assert.strictEqual(views[0].unit, 'dBFS');

  // 2. pollStatus() switches AGC -> manual calibrated dBm BEFORE next SSE frame
  fetchPayload = {
    state: 'sweeping', demo: true, calibrated: true, cal_loaded: true,
    cal_path: '/run/w1700k-cal.json', unit: 'dBm',
    config: { bands_mask: 1, perf: 1, fft_n: 256, rate_hz: 5, avg_blocks: 2, paused: false, gain: '4,9' },
    bands: [{ band: 0, calibrated: true }, { band: 1, calibrated: true }, { band: 2, calibrated: false }],
  };
  await api.pollStatus();
  assert.strictEqual(views[0].calibrated, true);
  assert.strictEqual(views[0].cur, null);
  assert.strictEqual(views[0].smooth, null);
  assert.strictEqual(views[0].peak, null);
  assert.strictEqual(views[0].wfPending.length, 0);

  // 3. Next calibrated dBm frame must cleanly re-initialize cur/smooth/peak without throwing!
  api.ingestFrame({
    band: 0, min_db: -138.5, step_db: 0.5, calibrated: true, unit: 'dBm',
    peak_db: -48.5, floor_db: -108.5, occ_pct: 10.0, sweep_ms: 5.0, fft_n: 256,
    q: [60, 80, 180, 70],
  });
  assert.strictEqual(views[0].cur.length, 4);
  assert.strictEqual(views[0].smooth.length, 4);
  assert.strictEqual(views[0].peak.length, 4);
  assert.strictEqual(views[0].unit, 'dBm');
  assert.ok(Math.abs(views[0].cur[2] - (-138.5 + 180 * 0.5)) < 1e-5);

  // 4. Switch back to AGC (dBFS) via pollStatus() then ingest dBFS frame
  fetchPayload = {
    state: 'sweeping', demo: true, calibrated: false, cal_loaded: true,
    cal_path: '/run/w1700k-cal.json', unit: 'dBFS',
    config: { bands_mask: 1, perf: 1, fft_n: 256, rate_hz: 5, avg_blocks: 2, paused: false, gain: 'agc' },
    bands: [{ band: 0, calibrated: false }, { band: 1, calibrated: false }, { band: 2, calibrated: false }],
  };
  await api.pollStatus();
  api.ingestFrame({
    band: 0, min_db: -120.0, step_db: 0.5, calibrated: false, unit: 'dBFS',
    peak_db: -30.0, floor_db: -90.0, occ_pct: 10.0, sweep_ms: 5.0, fft_n: 256,
    q: [60, 80, 180, 70],
  });
  assert.strictEqual(views[0].cur.length, 4);
  assert.strictEqual(views[0].smooth.length, 4);
  assert.strictEqual(views[0].peak.length, 4);
  assert.strictEqual(views[0].unit, 'dBFS');

  // 5. Defensive guard even if smooth/peak were nulled while cur stayed non-null
  views[0].smooth = null;
  views[0].peak = null;
  api.ingestFrame({
    band: 0, min_db: -120.0, step_db: 0.5, calibrated: false, unit: 'dBFS',
    peak_db: -30.0, floor_db: -90.0, occ_pct: 10.0, sweep_ms: 5.0, fft_n: 256,
    q: [60, 80, 180, 70],
  });
  assert.strictEqual(views[0].smooth.length, 4);
  assert.strictEqual(views[0].peak.length, 4);
  console.log('NODE_CAL_TRANSITION_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
            run = subprocess.run(['node', '-e', node_regression, str(js_path)],
                                 capture_output=True, text=True, check=True)
            self.assertIn('NODE_CAL_TRANSITION_OK', run.stdout)
        finally:
            js_path.unlink(missing_ok=True)


if __name__ == '__main__':
    unittest.main()
