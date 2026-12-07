# SPDX-License-Identifier: MIT
"""End-to-end tests for T1-06: Tri-Band Background DSP Occupancy.

Covers:
  1. Native C ASAN+UBSAN harness (tests/triband_occ_check.c): ABI bounds, seqlock
     torn-read rejection, stale detection, malformed SRAM clamping, JSON truncation.
  2. Native DSP occ.c OCC_FAST_SUMMARY verification on snapshot #1 (before 64-snapshot
     noise learning completes): tone detection, FFT-shifted bin alignment, dBFS range.
  3. Built firmware/build/firmware.json & container sanity (WM + DSP + WA + patch).
  4. Live w1700k-hubd E2E: GET /api/services with mock SRAM file (available=true,
     3 bands 2.4/5/6 GHz, busy_pct/noise_floor_db/peak_db/bins) AND unavailable radio
     fallback (available=false, zero errors).
  5. Live w1700k-sigwatchd E2E: GET /api/status + SSE stream with mock SRAM file
     AND unavailable radio fallback.
  6. Hub & SigWatch SPA hygiene: node --check clean, zero innerHTML/outerHTML/
     document.write, zero external CDNs, DOM-only triband rendering.
"""
import http.client
import json
import math
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CC = shutil.which('gcc') or shutil.which('cc') or shutil.which('clang')
NODE = shutil.which('node')

TRIBAND_MAGIC = 0x434F4254  # 'TBOC'
TRIBAND_VER = 1
BF_VALID = 1 << 0
BF_ACTIVE = 1 << 1
BF_STREAMING = 1 << 2
BF_WINDOW = 1 << 3
BF_LEARNED = 1 << 5


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def build_mock_sram(seq_base=20):
    """Build a 336-byte (84-word) little-endian MT7996 tri-band SRAM image."""
    hdr = [0] * 12
    hdr[0] = TRIBAND_MAGIC
    hdr[1] = TRIBAND_VER
    hdr[2] = 1        # ENABLE
    hdr[3] = 1        # RUNNING
    hdr[4] = 0        # active_band = 0 (2.4 GHz)
    hdr[5] = 0x7      # DSP0 + DSP1 + DSP2
    hdr[6] = 150      # period_ms
    hdr[9] = 35000    # cycles
    hdr[10] = 88      # updates
    hdr[11] = 0       # errors

    band_specs = [
        (0, 2442, 80, -935, -410, 425, 180, BF_STREAMING),
        (1, 5250, 160, -960, -520, 210, 90, BF_WINDOW),
        (2, 6105, 160, -985, -715, 65, 20, BF_WINDOW),
    ]
    words = list(hdr)
    for b, lo, bw, nf, pk, busy, strong, mode_flag in band_specs:
        flags = BF_VALID | BF_ACTIVE | BF_LEARNED | mode_flag | (b << 8) | (b << 10)
        slot = [0] * 24
        slot[0] = seq_base + 2 * b
        slot[1] = flags
        slot[2] = lo
        slot[3] = bw
        slot[4] = (nf & 0xFFFF) | ((pk & 0xFFFF) << 16)
        slot[5] = (busy & 0xFFFF) | ((strong & 0xFFFF) << 16)
        slot[6] = 50 + b
        slot[7] = 12345 + b
        for wi in range(16):
            packed = 0
            for j in range(4):
                k = wi * 4 + j
                raw = 176 if k == (20 + b * 4) else (64 + b * 2)
                packed |= raw << (8 * j)
            slot[8 + wi] = packed
        words.extend(slot)
    return struct.pack(f'<{len(words)}I', *words)


def http_get_json(port, path, timeout=5.0):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        conn.request('GET', path)
        resp = conn.getresponse()
        body = resp.read().decode('utf-8', 'replace')
        return resp.status, json.loads(body)
    finally:
        conn.close()


def wait_port_ready(port, path, timeout=8.0):
    deadline = time.monotonic() + timeout
    last_err = None
    while time.monotonic() < deadline:
        try:
            st, data = http_get_json(port, path, timeout=1.0)
            if st == 200:
                return data
        except Exception as exc:
            last_err = exc
        time.sleep(0.1)
    raise AssertionError(f'service on :{port}{path} did not become ready: {last_err}')


class TribandOccTests(unittest.TestCase):
    @unittest.skipUnless(CC, 'needs a C compiler')
    def test_c_asan_ubsan_harness(self):
        with tempfile.TemporaryDirectory(prefix='triband-asan-') as td:
            exe = Path(td) / 'triband_occ_check'
            cmd = [
                CC, '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                f'-I{ROOT / "include"}', f'-I{ROOT / "include/uapi"}',
                f'-I{ROOT / "firmware"}', f'-I{ROOT / "services/common/src"}',
                str(ROOT / 'tests/triband_occ_check.c'),
                str(ROOT / 'services/common/src/triband_occ.c'),
                '-lm', '-o', str(exe),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn('all checks passed', run.stdout)

    @unittest.skipUnless(CC, 'needs a C compiler')
    def test_dsp_occ_fast_summary_snapshot_one(self):
        """Verify DSP occ.c emits a valid OCC_FAST_SUMMARY on snapshot #1 with tone at bin +10."""
        sys.path.insert(0, str(ROOT / 'firmware'))
        import own  # noqa: E402

        with tempfile.TemporaryDirectory(prefix='dsp-fast-') as td:
            tmp = Path(td)
            (tmp / 'tables.h').write_text(own.dsp_tables(), encoding='utf-8')
            driver = tmp / 'fast_check.c'
            driver.write_text('''
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "occ_layout.h"
uint8_t occ_dtcm[0x10000];
#define OCC_NATIVE 1
#include "occ.c"
int main(void) {
    memset(occ_dtcm, 0, sizeof(occ_dtcm));
    uint32_t *samp = (uint32_t *)(occ_dtcm + OCC_SAMPLE_AT);
    uint32_t rng = 0x12345678u;
    for (unsigned n = 0; n < OCC_SAMPLES; n++) {
        double ph = 2.0 * 3.14159265358979323846 * 10.0 * (double)n / 64.0;
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        int ni = (int)(rng & 0xffu) - 128;
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        int nq = (int)(rng & 0xffu) - 128;
        int i = (int)lrint(1200.0 * cos(ph)) + ni;
        int q = (int)lrint(1200.0 * sin(ph)) + nq;
        samp[n] = (((uint32_t)i & 0x3fffu) << 16) | ((uint32_t)q & 0x3fffu);
    }
    *(volatile uint32_t *)(occ_dtcm + OCC_FLAGS) = OCC_FLAG_RESET;
    *(volatile float *)(occ_dtcm + OCC_THRESHOLD) = 4.0f;
    *(volatile uint32_t *)(occ_dtcm + OCC_EVERY) = 64u;
    occ_serve(1u);
    const struct occ_fast_summary *fs = (const struct occ_fast_summary *)(occ_dtcm + OCC_FAST_SUMMARY);
    assert(fs->magic == OCC_FAST_MAGIC);
    assert(fs->seq == 1u);
    int16_t nf_x10 = (int16_t)(fs->levels & 0xffffu);
    int16_t pk_x10 = (int16_t)((fs->levels >> 16) & 0xffffu);
    uint16_t busy_x10 = (uint16_t)(fs->occ & 0xffffu);
    assert(pk_x10 > nf_x10 + 150); /* tone > 15 dB above noise floor */
    assert(busy_x10 > 0u && busy_x10 < 500u);
    /* Bin +10 in FFT-shifted order sits at index (10 + 32) = 42. */
    uint8_t b42 = (uint8_t)((fs->bins[42 / 4] >> (8 * (42 % 4))) & 0xffu);
    uint8_t b16 = (uint8_t)((fs->bins[16 / 4] >> (8 * (16 % 4))) & 0xffu);
    assert(b42 > b16 + 30u); /* > 15 dB higher than quiet bin */
    puts("dsp_fast_ok");
    return 0;
}
''', encoding='utf-8')
            exe = tmp / 'fast_check'
            res = subprocess.run([
                CC, '-std=gnu11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined',
                f'-I{tmp}', f'-I{ROOT / "firmware/dsp"}',
                str(driver), '-lm', '-o', str(exe),
            ], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=15)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn('dsp_fast_ok', run.stdout)

    def test_firmware_manifest_and_binaries(self):
        meta_path = ROOT / 'firmware/build/firmware.json'
        self.assertTrue(meta_path.is_file(), 'firmware/build/firmware.json missing')
        meta = json.loads(meta_path.read_text(encoding='utf-8'))
        files = {entry['file']: entry for entry in meta.get('containers', [])}
        for name in ('w1700k_rom_patch.bin', 'w1700k_wm.bin', 'w1700k_dsp.bin', 'w1700k_wa.bin'):
            self.assertIn(name, files)
            p = ROOT / 'firmware/build' / name
            self.assertTrue(p.is_file(), f'missing {p}')
            self.assertEqual(p.stat().st_size, files[name]['size'])

    def test_hub_e2e_triband_live_and_unavailable(self):
        hub_bin = ROOT / 'services/hub/build/host/w1700k-hubd'
        if not hub_bin.is_file():
            subprocess.run([sys.executable, str(ROOT / 'services/hub/build.py'), 'host'], check=True)
        self.assertTrue(hub_bin.is_file())

        with tempfile.TemporaryDirectory(prefix='hub-triband-') as td:
            tdp = Path(td)
            sram = tdp / 'triband.bin'
            sram.write_bytes(build_mock_sram(seq_base=24))
            port = free_port()
            env = dict(os.environ)
            env['W1700K_TRIBAND_DEV'] = str(sram)
            proc = subprocess.Popen([
                str(hub_bin),
                '--listen', '127.0.0.1',
                '--port', str(port),
                '--state', str(tdp / 'state.json'),
                '--status', str(tdp / 'hub.status'),
                '--radio-dev', '/dev/w1700k-sdr',
            ], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                data = wait_port_ready(port, '/api/services')
                tb = data.get('triband_occ')
                self.assertIsInstance(tb, dict)
                self.assertTrue(tb.get('available'))
                self.assertEqual(tb.get('dsp_mask'), 7)
                self.assertEqual(len(tb.get('bands', [])), 3)
                b0, b1, b2 = tb['bands']
                self.assertEqual(b0['id'], '2g4')
                self.assertTrue(b0['streaming'])
                self.assertTrue(b0['fresh'])
                self.assertAlmostEqual(b0['busy_pct'], 42.5, places=1)
                self.assertEqual(len(b0['bins']), 16)
                self.assertEqual(b1['id'], '5g')
                self.assertEqual(b1['dsp_core'], 1)
                self.assertEqual(b1['lo_mhz'], 5250)
                self.assertEqual(b2['id'], '6g')
                self.assertEqual(b2['dsp_core'], 2)
                self.assertEqual(b2['lo_mhz'], 6105)
            finally:
                proc.terminate()
                proc.wait(timeout=5)

            # Unavailable device fallback (no crash, available=false)
            port2 = free_port()
            env2 = dict(os.environ)
            env2['W1700K_TRIBAND_DEV'] = str(tdp / 'missing.bin')
            proc2 = subprocess.Popen([
                str(hub_bin),
                '--listen', '127.0.0.1',
                '--port', str(port2),
                '--state', str(tdp / 'state2.json'),
                '--status', str(tdp / 'hub2.status'),
                '--radio-dev', '/dev/w1700k-sdr',
            ], env=env2, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                data2 = wait_port_ready(port2, '/api/services')
                tb2 = data2.get('triband_occ')
                self.assertIsInstance(tb2, dict)
                self.assertFalse(tb2.get('available'))
                self.assertEqual(tb2.get('bands'), [])
            finally:
                proc2.terminate()
                proc2.wait(timeout=5)

    def test_sigwatch_e2e_triband_status_and_sse(self):
        sw_bin = ROOT / 'services/sigwatch/build/host/w1700k-sigwatchd'
        if not sw_bin.is_file():
            subprocess.run([sys.executable, str(ROOT / 'services/sigwatch/build.py'), 'host'], check=True)
        self.assertTrue(sw_bin.is_file())

        with tempfile.TemporaryDirectory(prefix='sw-triband-') as td:
            tdp = Path(td)
            sram = tdp / 'triband.bin'
            sram.write_bytes(build_mock_sram(seq_base=40))
            port = free_port()
            env = dict(os.environ)
            env['W1700K_TRIBAND_DEV'] = str(sram)
            proc = subprocess.Popen([
                str(sw_bin),
                '--listen', '127.0.0.1',
                '--port', str(port),
                '--ble-dev', 'none',
                '--dfs-dev', 'none',
                '--gps-url', 'none',
                '--events-sock', 'none',
                '--status', str(tdp / 'sw.status'),
                '--rules', str(tdp / 'rules.conf'),
            ], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                st = wait_port_ready(port, '/api/status')
                tb = st.get('triband_occ')
                self.assertIsInstance(tb, dict)
                self.assertTrue(tb.get('available'))
                self.assertEqual(len(tb.get('bands', [])), 3)
                self.assertEqual(tb['bands'][1]['lo_mhz'], 5250)
                self.assertEqual(tb['bands'][2]['lo_mhz'], 6105)

                # Verify SSE initial status event also includes triband_occ
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=4.0)
                try:
                    conn.request('GET', '/api/events')
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    raw = b''
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and b'triband_occ' not in raw:
                        chunk = resp.read1(4096) if hasattr(resp, 'read1') else resp.read(2048)
                        if not chunk:
                            break
                        raw += chunk
                    self.assertIn(b'"triband_occ":', raw)
                finally:
                    conn.close()
            finally:
                proc.terminate()
                proc.wait(timeout=5)

            # Unavailable device fallback
            port2 = free_port()
            env2 = dict(os.environ)
            env2['W1700K_TRIBAND_DEV'] = str(tdp / 'missing.bin')
            proc2 = subprocess.Popen([
                str(sw_bin),
                '--listen', '127.0.0.1',
                '--port', str(port2),
                '--ble-dev', 'none',
                '--dfs-dev', 'none',
                '--gps-url', 'none',
                '--events-sock', 'none',
                '--status', str(tdp / 'sw2.status'),
                '--rules', str(tdp / 'rules2.conf'),
            ], env=env2, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                st2 = wait_port_ready(port2, '/api/status')
                self.assertFalse(st2['triband_occ']['available'])
                self.assertEqual(st2['triband_occ']['bands'], [])
            finally:
                proc2.terminate()
                proc2.wait(timeout=5)

    def test_spas_dom_only_and_node_check(self):
        for rel in ('services/hub/web/index.html', 'services/sigwatch/web/index.html'):
            html = (ROOT / rel).read_text(encoding='utf-8')
            self.assertIn('triband-strip', html, rel)
            self.assertIn('renderTriband', html, rel)
            m_tb = re.search(r'function renderTriband\(tb\)\s*\{.*?\n\}', html, re.S)
            self.assertIsNotNone(m_tb, rel)
            self.assertNotIn('innerHTML', m_tb.group(0), rel)
            self.assertNotIn('outerHTML', html, rel)
            self.assertNotIn('document.write', html, rel)
            self.assertNotIn('cdn.', html.lower(), rel)
            if rel.startswith('services/sigwatch/'):
                self.assertNotIn('innerHTML', html, rel)
            scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.S)
            self.assertTrue(scripts, rel)
            if NODE:
                with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as f:
                    f.write('\n'.join(scripts))
                    js_path = f.name
                try:
                    chk = subprocess.run([NODE, '--check', js_path], capture_output=True, text=True)
                    self.assertEqual(chk.returncode, 0, f'{rel}: {chk.stderr}')
                finally:
                    os.unlink(js_path)


if __name__ == '__main__':
    unittest.main()
