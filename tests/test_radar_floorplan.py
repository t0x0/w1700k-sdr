#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tests for T2-12: Interactive CSI Room Floorplan, Respiration Oscilloscope & Acoustic Doppler Sonar."""
import json
import lzma
import math
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
RADAR_DIR = ROOT / 'services' / 'radar'
WEB_HTML = RADAR_DIR / 'web' / 'index.html'
BIN = RADAR_DIR / 'build' / 'host' / 'w1700k-radard'


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class RadarFloorplanSpaTests(unittest.TestCase):
    def test_spa_hygiene_relative_urls_and_budget(self):
        html = WEB_HTML.read_text(encoding='utf-8')
        # Strict DOM-only / offline hygiene
        for forbidden in ('innerHTML', 'outerHTML', 'document.write', 'https://', 'http://'):
            self.assertNotIn(forbidden, html, f'forbidden token {forbidden!r} found in radar SPA')

        # Strictly relative API/SSE endpoints for both :57023 and Hub /svc/radar/
        for rel in ("'./api/control'", "'./api/status'", "'./events'"):
            self.assertIn(rel, html)
        self.assertIn("location.pathname.startsWith('/svc/')", html)

        # Required T2-12 UI controls & persistence markers
        for marker in (
            'id="floorCv"', 'id="btnFpMove"', 'id="btnFpWall"',
            'id="btnFpUndo"', 'id="btnFpClearWalls"', 'id="btnFpAutoAp"',
            'id="btnFpExport"', 'id="btnFpImport"', 'id="btnFpReset"',
            'id="respCv"', 'id="respScopeBpm"', 'id="respQual"',
            'id="btnSonar"', 'id="sonarMode"', 'id="sonarVol"',
            'w1700k_radar_floorplan_v1', 'localStorage', 'AudioContext',
            'let sonarEnabled = false;',
        ):
            self.assertIn(marker, html, f'missing expected T2-12 marker {marker!r}')

        # Compressed size check (baseline ~7.9 KiB xz; delta must stay < 15 KiB compressed)
        xz_size = len(lzma.compress(html.encode('utf-8')))
        self.assertLess(xz_size, 22 * 1024, f'compressed SPA too large: {xz_size} B')

        # Exactly one script tag and clean JS syntax via node --check
        scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.S)
        self.assertEqual(len(scripts), 1)
        if not shutil.which('node'):
            self.skipTest('node not available')
        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as tf:
            tf.write(scripts[0])
            js_path = Path(tf.name)
        self.addCleanup(js_path.unlink, True)
        subprocess.run(['node', '--check', str(js_path)], check=True)

    def test_floorplan_fresnel_respiration_sonar_logic_in_node(self):
        if not shutil.which('node'):
            self.skipTest('node not available')
        html = WEB_HTML.read_text(encoding='utf-8')
        js = re.findall(r'<script[^>]*>(.*?)</script>', html, re.S)[0]
        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as tf:
            tf.write(js)
            js_path = Path(tf.name)
        self.addCleanup(js_path.unlink, True)

        node_script = r"""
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
  'defaultFloorplanState', 'validateFloorplanState', 'autoPlaceAp',
  'segmentsIntersect', 'computeFresnelCorridor', 'evalRespirationGate',
  'computeBrowserCsiWave', 'computeSonarParams'
];
const code = fns.map(extractFn).join('\n') + '\nreturn { ' + fns.join(', ') + ' };';
const api = new Function(code)();

// 1. Floorplan validation, clamping, limits & prototype-pollution resistance
const def = api.defaultFloorplanState();
assert.strictEqual(def.version, 1);
assert.strictEqual(def.walls.length, 0);

const polluted = JSON.parse('{"anchor":{"x":-5,"y":9},"walls":[{"x1":0.1,"y1":0.1,"x2":0.8,"y2":0.1},{"x1":0.2,"y1":0.2,"x2":0.201,"y2":0.201},{"x1":null,"y1":0,"x2":1,"y2":1}],"pinned":{"02:00:00:00:00:01":{"x":0.25,"y":0.75},"__proto__":{"x":0.5,"y":0.5},"constructor":{"x":0.5,"y":0.5},"bad":{"x":null,"y":0.5}}}');
const clean = api.validateFloorplanState(polluted);
assert.strictEqual(clean.anchor.x, 0.04);
assert.strictEqual(clean.anchor.y, 0.94);
assert.strictEqual(clean.walls.length, 1);
assert.deepStrictEqual(clean.pinned['02:00:00:00:00:01'], { x: 0.25, y: 0.75 });
assert.strictEqual(Object.prototype.hasOwnProperty.call(clean.pinned, '__proto__'), false);
assert.strictEqual(Object.prototype.hasOwnProperty.call(clean.pinned, 'constructor'), false);
assert.strictEqual(Object.prototype.hasOwnProperty.call(clean.pinned, 'bad'), false);
assert.deepStrictEqual(api.validateFloorplanState(null), def);
assert.deepStrictEqual(api.validateFloorplanState([]), def);

// Wall cap at 64
const manyWalls = { walls: Array.from({ length: 100 }, (_, i) => ({ x1: 0.1, y1: 0.1, x2: 0.9, y2: 0.2 + (i % 5) * 0.1 })) };
assert.strictEqual(api.validateFloorplanState(manyWalls).walls.length, 64);

// 2. Perimeter AP auto-placement
const p0 = api.autoPlaceAp('02:00:00:17:00:01', 0, 4, 45);
const p1 = api.autoPlaceAp('02:00:00:17:00:02', 1, 4, -120);
assert.ok(p0.x >= 0.08 && p0.x <= 0.92 && p0.y >= 0.11 && p0.y <= 0.89);
assert.ok(p1.x >= 0.08 && p1.x <= 0.92 && p1.y >= 0.11 && p1.y <= 0.89);
assert.ok(Math.hypot(p0.x - p1.x, p0.y - p1.y) > 0.15);

// 3. Through-wall intersection
const hit = api.segmentsIntersect(0, 50, 100, 50, 50, 0, 50, 100);
assert.ok(hit && Math.abs(hit.x - 50) < 1e-6 && Math.abs(hit.y - 50) < 1e-6);
assert.strictEqual(api.segmentsIntersect(0, 0, 10, 0, 0, 10, 10, 10), null);

// 4. Fresnel corridor intensity & Doppler ripple count/direction
const cStill = api.computeFresnelCorridor({ x: 300, y: 200 }, { x: 600, y: 200 }, 2, 0, 1.0);
const cActPos = api.computeFresnelCorridor({ x: 300, y: 200 }, { x: 600, y: 200 }, 85, 14, 1.0);
const cActNeg = api.computeFresnelCorridor({ x: 300, y: 200 }, { x: 600, y: 200 }, 85, -14, 1.0);
assert.ok(cActPos.heatAlpha > cStill.heatAlpha * 3);
assert.strictEqual(cStill.rings.length, 1);
assert.strictEqual(cActPos.rings.length, 4);
assert.notStrictEqual(cActPos.rings[0].pos, cActNeg.rings[0].pos);

// 5. Respiration 6-30 BPM + SNR + stillness quality gate
const locked = api.evalRespirationGate({
  sense_mode: 'detail', state: 'STILL', motion_score: 3.0,
  source_snr_db: 26.0, breath_bpm: 14.2, breath_conf: 0.65
});
assert.strictEqual(locked.status, 'LOCKED');
assert.strictEqual(locked.locked, true);
assert.strictEqual(locked.bpm, 14.2);

const motHold = api.evalRespirationGate({
  sense_mode: 'detail', state: 'MOTION', motion_score: 48.0,
  source_snr_db: 28.0, breath_bpm: 15.0, breath_conf: 0.80
});
assert.strictEqual(motHold.status, 'MOTION HOLD');
assert.strictEqual(motHold.bpm, null);

const lowSnr = api.evalRespirationGate({
  sense_mode: 'detail', state: 'STILL', motion_score: 2.0,
  source_snr_db: 9.5, breath_bpm: 12.0, breath_conf: 0.70
});
assert.strictEqual(lowSnr.status, 'LOW SNR');
assert.strictEqual(lowSnr.bpm, null);

const outBand = api.evalRespirationGate({
  sense_mode: 'detail', state: 'STILL', motion_score: 2.0,
  source_snr_db: 25.0, breath_bpm: 33.5, breath_conf: 0.80
});
assert.strictEqual(outBand.status, 'ACQUIRING');
assert.strictEqual(outBand.bpm, null);

const rangeGate = api.evalRespirationGate({
  sense_mode: 'range', state: 'STILL', motion_score: 2.0,
  source_snr_db: 25.0, breath_bpm: 12.0, breath_conf: 0.80
});
assert.strictEqual(rangeGate.status, 'RANGE MODE');
assert.strictEqual(rangeGate.bpm, null);

// 6. Browser CSI slow-variation fallback handles phase wraparound
let st = null;
for (let k = 0; k < 20; k++) {
  const amp = Array.from({ length: 52 }, () => 1.0 + 0.08 * Math.sin(k * 0.4));
  const ph = Array.from({ length: 52 }, () => ((175 + 10 * Math.sin(k * 0.4) + 180) % 360) - 180);
  const res = api.computeBrowserCsiWave(amp, ph, st);
  st = res.state;
  assert.ok(Number.isFinite(res.sample) && res.sample >= -1 && res.sample <= 1);
}

// 7. Acoustic Doppler proximity sonar parameters (muted by default, quiet when STILL)
const sMuted = api.computeSonarParams({ motion_score: 90, peak_doppler_hz: 15 }, 'pulse', 50, false);
assert.strictEqual(sMuted.active, false);
assert.strictEqual(sMuted.gain, 0);

const sStill = api.computeSonarParams({ motion_score: 2, peak_doppler_hz: 0 }, 'pulse', 50, true);
assert.strictEqual(sStill.active, false);
assert.strictEqual(sStill.gain, 0);

const sLow = api.computeSonarParams({ motion_score: 20, peak_doppler_hz: 0 }, 'pulse', 50, true);
const sHighPos = api.computeSonarParams({ motion_score: 85, peak_doppler_hz: 15 }, 'pulse', 50, true);
const sHighNeg = api.computeSonarParams({ motion_score: 85, peak_doppler_hz: -15 }, 'tone', 50, true);
assert.strictEqual(sLow.active, true);
assert.strictEqual(sHighPos.active, true);
assert.ok(sHighPos.freqHz > sLow.freqHz);
assert.ok(sHighPos.freqHz > sHighNeg.freqHz);
assert.ok(sHighPos.intervalMs < sLow.intervalMs);
assert.ok(sHighPos.gain > sLow.gain && sHighPos.gain <= 0.16);
assert.strictEqual(sHighNeg.mode, 'tone');

console.log('NODE_RADAR_FLOORPLAN_OK');
"""
        res = subprocess.run(['node', '-e', node_script, str(js_path)],
                             capture_output=True, text=True, check=True)
        self.assertIn('NODE_RADAR_FLOORPLAN_OK', res.stdout)


class RadarBreathWaveBackendTests(unittest.TestCase):
    def test_demo_http_serves_floorplan_and_breath_wave(self):
        if not BIN.is_file():
            self.skipTest(f'host binary not built: {BIN}')
        port = _free_port()
        proc = subprocess.Popen(
            [str(BIN), '--demo', '--listen', '127.0.0.1', '--port', str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            url = f'http://127.0.0.1:{port}'
            st = None
            for _ in range(30):
                try:
                    with urllib.request.urlopen(url + '/api/status', timeout=2) as r:
                        st = json.loads(r.read().decode())
                        if st.get('frame', {}).get('seq', 0) > 0:
                            break
                except Exception:
                    time.sleep(0.1)
            self.assertIsNotNone(st)
            fr = st['frame']
            self.assertIn('breath_wave', fr)
            self.assertTrue(math.isfinite(fr['breath_wave']))
            self.assertGreaterEqual(fr['breath_wave'], -1.0)
            self.assertLessEqual(fr['breath_wave'], 1.0)

            with urllib.request.urlopen(url + '/', timeout=2) as r:
                html = r.read().decode()
                self.assertIn('id="floorCv"', html)
                self.assertIn('id="respCv"', html)
                self.assertIn('id="btnSonar"', html)
                self.assertNotIn('innerHTML', html)

            # Switch to Range mode -> breath_wave must be 0.0
            req = urllib.request.Request(
                url + '/api/control',
                data=json.dumps({'sense_mode': 1}).encode(),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with urllib.request.urlopen(req, timeout=2) as r:
                self.assertEqual(json.loads(r.read().decode())['config']['sense_mode'], 1)
            with urllib.request.urlopen(url + '/events', timeout=4) as r:
                deadline = time.monotonic() + 4.0
                got_rng = None
                while time.monotonic() < deadline:
                    line = r.readline().decode(errors='replace').strip()
                    if line.startswith('data: '):
                        ev = json.loads(line[6:])
                        if ev.get('sense_mode') == 'range':
                            got_rng = ev
                            break
            self.assertIsNotNone(got_rng)
            self.assertEqual(got_rng.get('breath_wave'), 0.0)
        finally:
            proc.terminate()
            self.assertEqual(proc.wait(timeout=5), 0)

    def test_c_doppler_breath_wave_asan_ubsan(self):
        """Compile radar_doppler.c + radar_http.c with ASAN+UBSAN and verify sign-stable breath_wave."""
        if not shutil.which('gcc'):
            self.skipTest('gcc not available')
        harness = r"""
#include <assert.h>
#include <complex.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "radar.h"

const unsigned char radar_web_index_html[] = "<html></html>";
const size_t radar_web_index_html_len = 13;

static void push_obs(struct radar_doppler *d, double t_s, float breath_phase, float dopp_hz)
{
    struct radar_csi_obs obs;
    memset(&obs, 0, sizeof(obs));
    obs.t_s = t_s;
    obs.ta[0] = 0x02; obs.ta[1] = 0x00; obs.ta[2] = 0x00;
    obs.ta[3] = 0x17; obs.ta[4] = 0x00; obs.ta[5] = 0x12;
    obs.have_ta = 1;
    obs.fc_type = 0;
    obs.fc_subtype = 8;
    obs.snr_db = 30.0f;
    obs.rssi0_dbfs = -30.0f;
    obs.rssi1_dbfs = -31.0f;
    obs.cfo_hz = 1200.0f;
    obs.dual_rx = 1;
    double lo = fmod(t_s * 73.1, 6.2831853);
    radar_cf lo_rot = (float)cos(lo) + I * (float)sin(lo);
    for (int k = 0; k < RADAR_SUBCARRIERS; k++) {
        radar_cf dyn = 0.0f;
        if (dopp_hz != 0.0f) {
            double p = 6.2831853 * dopp_hz * t_s;
            dyn = 0.45f * ((float)cos(p) + I * (float)sin(p));
        } else {
            double bph = 0.30 * sin((double)breath_phase);
            dyn = 0.10f * ((float)cos(bph) + I * (float)sin(bph));
        }
        obs.h0[k] = 1000.0f * lo_rot;
        obs.h1[k] = (850.0f * ((float)cos(0.6) + I * (float)sin(0.6)) + 1000.0f * dyn) * lo_rot;
    }
    radar_doppler_push(d, &obs);
}

int main(void)
{
    struct radar_doppler *d = radar_doppler_new();
    assert(d != NULL);
    struct radar_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.band = 1; cfg.channel = 36; cfg.freq_mhz = 5180.0;
    cfg.dual_rx = 1; cfg.csi_mode = RADAR_CSI_AUTO; cfg.sense_mode = RADAR_MODE_DETAIL;
    cfg.doppler_span_hz = 25.0f; cfg.sensitivity = 1.0f; cfg.target_source_id = -1;
    radar_doppler_set_config(d, &cfg);

    /* 18 s calm 12 BPM (0.20 Hz) breathing at 10 Hz beacons */
    float min_w = 1.0f, max_w = -1.0f, max_step = 0.0f;
    int crossings = 0, last_sign = 0;
    float prev_w = 0.0f;
    struct radar_frame f;
    for (int tick = 0; tick < 180; tick++) {
        double t = tick * 0.1;
        push_obs(d, t, (float)(6.2831853 * 0.20 * t), 0.0f);
        radar_doppler_compute(d, t, &f);
        assert(isfinite(f.breath_wave));
        assert(f.breath_wave >= -1.0f && f.breath_wave <= 1.0f);
        if (tick >= 90) {
            if (f.breath_wave < min_w) min_w = f.breath_wave;
            if (f.breath_wave > max_w) max_w = f.breath_wave;
            if (tick > 90) {
                float step = fabsf(f.breath_wave - prev_w);
                if (step > max_step) max_step = step;
            }
            if (f.breath_wave > 0.10f) {
                if (last_sign < 0) crossings++;
                last_sign = 1;
            } else if (f.breath_wave < -0.10f) {
                if (last_sign > 0) crossings++;
                last_sign = -1;
            }
            prev_w = f.breath_wave;
        }
    }
    assert(f.breath_bpm >= 10.5f && f.breath_bpm <= 13.5f);
    assert(f.breath_conf >= 0.35f);
    /* Sign-stabilized waveform should oscillate cleanly across + and - without PC1 polarity flips */
    assert(max_w > 0.15f && min_w < -0.15f);
    assert(crossings >= 2 && crossings <= 6);
    assert(max_step < 0.45f);

    char jbuf[16384];
    int jlen = radar_format_frame_json(&f, jbuf, sizeof(jbuf));
    assert(jlen > 0 && strstr(jbuf, "\"breath_wave\":") != NULL);

    /* Switch to Range mode -> breath_wave must zero cleanly */
    cfg.sense_mode = RADAR_MODE_RANGE;
    radar_doppler_set_config(d, &cfg);
    push_obs(d, 18.1, 0.0f, 0.0f);
    radar_doppler_compute(d, 18.1, &f);
    assert(f.breath_wave == 0.0f);
    assert(f.breath_bpm == 0.0f);

    radar_doppler_free(d);
    printf("ASAN_BREATH_WAVE_OK min=%.3f max=%.3f step=%.3f crossings=%d\n",
           (double)min_w, (double)max_w, (double)max_step, crossings);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / 'check_bw.c'
            exe = Path(td) / 'check_bw'
            src.write_text(harness, encoding='utf-8')
            cmd = [
                'gcc', '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                f'-I{RADAR_DIR / "src"}',
                f'-I{ROOT / "services" / "common" / "src"}',
                str(src),
                str(RADAR_DIR / 'src' / 'radar_doppler.c'),
                str(RADAR_DIR / 'src' / 'radar_http.c'),
                '-lm', '-lpthread', '-o', str(exe),
            ]
            subprocess.run(cmd, check=True)
            res = subprocess.run([str(exe)], capture_output=True, text=True, check=True, timeout=30)
            self.assertIn('ASAN_BREATH_WAVE_OK', res.stdout)


if __name__ == '__main__':
    unittest.main()
