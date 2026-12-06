# SPDX-License-Identifier: MIT
"""Tests for T1-10 Click-to-Demodulate ("Spectrum-to-Service") Handoff.

Covers:
  1. Hub POST /api/handoff across 2.4 GHz (ISM + above-ISM OOB), 5 GHz, and 6 GHz targets:
     atomic override.conf generation, ESB_FILTER=320 preservation, service start invocation,
     redirect_url (/svc/<id>/ or /), and spa_port response metadata.
  2. Hub POST /api/action with validated per-service `overrides` object (and merging with
     existing override.conf).
  3. Strict HTTP 400 validation with ZERO file writes & ZERO script invocations on:
     tx handoff, unknown/non-handoff services, out-of-range or malformed freq_mhz,
     mismatched band/freq, band-incompatible services, unknown keys, shell metacharacters,
     path traversal, shadowed duplicate bad keys, and out-of-range values.
  4. Spectrum SPA (`services/spectrum/web/index.html`) JS syntax (`node --check`),
     zero `innerHTML`, zero external CDN URLs, and direct `node` execution of
     `classifyHandoffTargets`, `handoffEndpoint`, and `handoffNavUrl`.
"""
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
SPEC_HTML = ROOT / 'services/spectrum/web/index.html'


class SpectrumHandoffHubTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not HUB_BIN.is_file():
            subprocess.check_call(['uv', 'run', str(ROOT / 'services/hub/build.py'), 'host'])

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-handoff-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.log = self.tmp / 'actions.log'
        self.log.write_text('')
        self.state_file = self.tmp / 'state.json'
        self.status_file = self.tmp / 'hub-status.json'
        self.port_file = self.tmp / 'port'

        self.run_dirs = {}
        self.scripts = {}
        for name in ('sniffer', 'sigwatch', 'gpsview', 'spectrum', 'radar',
                     'elrs', 'esb', 'esb-video', 'droneid', 'sdr', 'tx'):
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
                f'  stop)  rm -f "{rdir}/wanted"; : > "{rdir}/hold"; echo "stopped {name}" ;;\n'
                '  *)     exit 2 ;;\n'
                'esac\n'
            )
            sc.chmod(0o755)
            self.scripts[name] = sc

        self.proc = subprocess.Popen(
            [
                str(HUB_BIN),
                '--listen', '127.0.0.1', '--port', '0',
                '--state', str(self.state_file),
                '--status', str(self.status_file),
                '--port-file', str(self.port_file),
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
                '--esb-http-port', '57015',
                '--esb-pcap-port', '57014',
                '--esb-video-script', str(self.scripts['esb-video']),
                '--esb-video-run', str(self.run_dirs['esb-video']),
                '--esb-video-port', '57017',
                '--droneid-script', str(self.scripts['droneid']),
                '--droneid-run', str(self.run_dirs['droneid']),
                '--droneid-port', '57016',
                '--sdr-script', str(self.scripts['sdr']),
                '--sdr-run', str(self.run_dirs['sdr']),
                '--sdr-port', '7700',
                '--tx-script', str(self.scripts['tx']),
                '--tx-run', str(self.run_dirs['tx']),
                '--tx-ctl-port', '7702',
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.addCleanup(self._stop_hub)

        self.port = None
        for _ in range(100):
            if self.port_file.is_file():
                txt = self.port_file.read_text().strip()
                if txt.isdigit():
                    self.port = int(txt)
                    break
            time.sleep(0.02)
        self.assertIsNotNone(self.port, 'w1700k-hubd did not write port file')

    def _stop_hub(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()

    def post_json(self, path, body):
        raw = body if isinstance(body, str) else json.dumps(body)
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        try:
            c.request('POST', path, body=raw, headers={'Content-Type': 'application/json'})
            r = c.getresponse()
            data = r.read().decode()
            return r.status, json.loads(data)
        finally:
            c.close()

    def read_ov(self, svc):
        p = self.run_dirs[svc] / 'override.conf'
        return p.read_text() if p.is_file() else ''

    def test_handoff_2g4_5g_6g_overrides_and_esb_filter_default(self):
        # 1. 2.4 GHz ISM -> ESB preserves ESB_FILTER=320 (not overridden) and sets ESB_BAND_MODE=wide
        code, res = self.post_json('/api/handoff', {'service': 'esb', 'freq_mhz': 2437.0, 'band': '2g4'})
        self.assertEqual(code, 200, res)
        self.assertTrue(res['ok'])
        self.assertEqual(res['service'], 'esb')
        self.assertEqual(res['band'], '2g4')
        self.assertAlmostEqual(res['freq_mhz'], 2437.0, places=2)
        self.assertEqual(res['redirect_url'], '/svc/esb/')
        self.assertEqual(res['spa_port'], 57015)
        self.assertGreaterEqual(res['overrides_written'], 1)
        ov = self.read_ov('esb')
        self.assertIn('ESB_BAND_MODE=wide\n', ov)
        self.assertNotIn('ESB_FILTER=', ov)

        # 2. Boundary 2484.0 MHz stays ISM (wide), while >2484 MHz (2495.5 MHz) sets ESB_BAND_MODE=oob,
        #    preserving default ESB_FILTER=320 in both cases.
        code, res = self.post_json('/api/handoff', {'service': 'esb', 'freq_mhz': 2484.0})
        self.assertEqual(code, 200, res)
        self.assertEqual(res['band'], '2g4')
        ov_2484 = self.read_ov('esb')
        self.assertIn('ESB_BAND_MODE=wide\n', ov_2484)
        self.assertNotIn('ESB_FILTER=', ov_2484)

        code, res = self.post_json('/api/handoff', {'service': 'esb', 'freq_mhz': 2495.5})
        self.assertEqual(code, 200, res)
        self.assertEqual(res['band'], '2g4')
        ov = self.read_ov('esb')
        self.assertIn('ESB_BAND_MODE=oob\n', ov)
        self.assertNotIn('ESB_FILTER=', ov)

        # 3. 2.4 GHz ISM -> ELRS
        code, res = self.post_json('/api/handoff', {'service': 'elrs', 'freq_mhz': 2440.0})
        self.assertEqual(code, 200, res)
        self.assertEqual(res['redirect_url'], '/svc/elrs/')
        self.assertEqual(res['spa_port'], 57013)

        # 4. 5 GHz UNII -> DroneID 5.8G + Radar 5G + Sniffer + Wideband SDR
        code, res = self.post_json('/api/handoff', {'service': 'droneid', 'freq_mhz': 5785.0})
        self.assertEqual(code, 200, res)
        self.assertEqual(res['band'], '5g')
        self.assertEqual(res['redirect_url'], '/svc/droneid/')
        self.assertIn('DRONEID_BAND=1\n', self.read_ov('droneid'))

        code, res = self.post_json('/api/handoff', {'service': 'radar', 'freq_mhz': 5745.0})
        self.assertEqual(code, 200, res)
        self.assertEqual(res['redirect_url'], '/svc/radar/')
        ov_r = self.read_ov('radar')
        self.assertIn('RADAR_BAND=5g\n', ov_r)
        self.assertIn('RADAR_CHANNEL=149\n', ov_r)

        code, res = self.post_json('/api/handoff', {'service': 'sdr', 'freq_mhz': 5745.0})
        self.assertEqual(code, 200, res)
        self.assertEqual(res['redirect_url'], '/')
        self.assertEqual(res['spa_port'], 0)
        ov_s = self.read_ov('sdr')
        self.assertIn('SDR_BAND=1\n', ov_s)
        self.assertIn('SDR_LO=5745000000\n', ov_s)

        # 5. 6 GHz (including exact 5925.0 MHz lower edge matching Spectrum SPA) -> Sniffer + Radar 6G + SDR 6G
        code, res = self.post_json('/api/handoff', {
            'service': 'sniffer', 'freq_mhz': 5925.0, 'band': '6g',
            'overrides': {'SNIFFER_TRIBAND': '1'},
        })
        self.assertEqual(code, 200, res)
        self.assertEqual(res['band'], '6g')
        self.assertEqual(res['redirect_url'], '/')
        self.assertIn('SNIFFER_TRIBAND=1\n', self.read_ov('sniffer'))

        code, res = self.post_json('/api/handoff', {'service': 'sniffer', 'freq_mhz': 6295.0})
        self.assertEqual(code, 200, res)
        self.assertEqual(res['band'], '6g')
        self.assertEqual(res['redirect_url'], '/')
        self.assertIn('SNIFFER_TRIBAND=1\n', self.read_ov('sniffer'))

        code, res = self.post_json('/api/handoff', {'service': 'radar', 'freq_mhz': 6295.0})
        self.assertEqual(code, 200, res)
        ov_r6 = self.read_ov('radar')
        self.assertIn('RADAR_BAND=6g\n', ov_r6)
        self.assertIn('RADAR_CHANNEL=69\n', ov_r6)

        code, res = self.post_json('/api/handoff', {'service': 'sdr', 'freq_mhz': 6295.0})
        self.assertEqual(code, 200, res)
        ov_s6 = self.read_ov('sdr')
        self.assertIn('SDR_BAND=2\n', ov_s6)
        self.assertIn('SDR_LO=6295000000\n', ov_s6)

        # Verify action scripts actually received start invocations
        actions = self.log.read_text().splitlines()
        self.assertIn('esb:start', actions)
        self.assertIn('elrs:start', actions)
        self.assertIn('droneid:start', actions)
        self.assertIn('radar:start', actions)
        self.assertIn('sdr:start', actions)
        self.assertIn('sniffer:start', actions)

    def test_action_with_validated_overrides_and_merge(self):
        # Seed existing override via /api/action
        code, res = self.post_json('/api/action', {
            'service': 'droneid', 'action': 'start',
            'overrides': {'DRONEID_BAND': '0', 'DRONEID_TURBO_ITERS': 12},
        })
        self.assertEqual(code, 200, res)
        ov = self.read_ov('droneid')
        self.assertIn('DRONEID_BAND=0\n', ov)
        self.assertIn('DRONEID_TURBO_ITERS=12\n', ov)

        # Second override merges cleanly without losing DRONEID_TURBO_ITERS
        code, res = self.post_json('/api/action', {
            'service': 'droneid', 'action': 'start',
            'overrides': {'DRONEID_BAND': '1'},
        })
        self.assertEqual(code, 200, res)
        ov2 = self.read_ov('droneid')
        self.assertIn('DRONEID_BAND=1\n', ov2)
        self.assertIn('DRONEID_TURBO_ITERS=12\n', ov2)

        # tx overrides via /api/action must be rejected with HTTP 400
        code, res = self.post_json('/api/action', {
            'service': 'tx', 'action': 'start',
            'overrides': {'TX_MODE': 'antenna'},
        })
        self.assertEqual(code, 400, res)
        self.assertEqual(self.read_ov('tx'), '')

    def test_strict_rejections_write_zero_files_and_spawn_zero_scripts(self):
        bad_payloads = [
            # tx handoff forbidden
            {'service': 'tx', 'freq_mhz': 2437.0},
            {'service': 'tx', 'band': '2g4'},
            # unsupported / unknown services
            {'service': 'unknown', 'freq_mhz': 2437.0},
            {'service': 'all', 'freq_mhz': 2437.0},
            {'service': 'gpsview', 'freq_mhz': 2437.0},
            {'freq_mhz': 2437.0},
            # out-of-range / malformed frequencies
            {'service': 'sdr', 'freq_mhz': 915.0},
            {'service': 'sdr', 'freq_mhz': 3500.0},
            {'service': 'sdr', 'freq_mhz': 9000.0},
            {'service': 'sdr', 'freq_mhz': '2437'},
            {'service': 'sdr', 'freq_mhz': None},
            # invalid band or band/freq mismatch
            {'service': 'sdr', 'band': '900m'},
            {'service': 'sdr', 'freq_mhz': 5745.0, 'band': '2g4'},
            # band incompatible with target service
            {'service': 'elrs', 'freq_mhz': 5745.0},
            {'service': 'esb', 'freq_mhz': 5745.0},
            {'service': 'droneid', 'freq_mhz': 6500.0},
            # unknown / injected / traversal overrides
            {'service': 'esb', 'freq_mhz': 2437.0, 'overrides': {'EVIL_KEY': '1'}},
            {'service': 'esb', 'freq_mhz': 2437.0, 'overrides': {'ESB_BAND_MODE': 'wide;id'}},
            {'service': 'esb', 'freq_mhz': 2437.0, 'overrides': {'ESB_BAND_MODE': '$(whoami)'}},
            {'service': 'esb', 'freq_mhz': 2437.0, 'overrides': {'ESB_BAND_MODE': '../etc/passwd'}},
            {'service': 'radar', 'freq_mhz': 5745.0, 'overrides': {'RADAR_CHANNEL': '999'}},
            {'service': 'esb', 'freq_mhz': 2437.0, 'overrides': 'not-an-object'},
            # shadowed duplicate bad key in raw JSON
            '{"service":"esb","freq_mhz":2437,"overrides":{"ESB_BAND_MODE":"$(id)","ESB_BAND_MODE":"wide"}}',
        ]
        for payload in bad_payloads:
            code, res = self.post_json('/api/handoff', payload)
            self.assertEqual(code, 400, f'expected 400 for {payload!r}, got {code}: {res}')
            self.assertFalse(res.get('ok', True))

        # Zero override.conf files written and zero scripts executed
        self.assertEqual(self.log.read_text(), '')
        for name in self.run_dirs:
            self.assertFalse((self.run_dirs[name] / 'override.conf').exists(),
                             f'unexpected override.conf created for {name}')


class SpectrumHandoffSpaTest(unittest.TestCase):
    def test_spa_js_syntax_zero_innerhtml_zero_cdns_and_classifier(self):
        html = SPEC_HTML.read_text()
        self.assertNotIn('innerHTML', html)
        self.assertNotIn('http://', html)
        self.assertNotIn('https://', html)
        for marker in ('id="handoffBar"', 'Inspect / Demodulate', '../../api/handoff', 'classifyHandoffTargets'):
            self.assertIn(marker, html)

        scripts = re.findall(r'<script[^>]*>(.*?)</script>', html, re.S)
        self.assertEqual(len(scripts), 1)
        js = scripts[0]

        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False) as tf:
            tf.write(js)
            js_path = Path(tf.name)
        self.addCleanup(js_path.unlink, True)

        # Syntax check
        subprocess.run(['node', '--check', str(js_path)], check=True)

        # Execute extracted classifier & URL helpers in Node without needing a browser DOM
        node_test = r"""
const fs = require('fs');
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
const code = [
  extractFn('classifyHandoffTargets'),
  extractFn('handoffEndpoint'),
  extractFn('handoffNavUrl'),
  'return { classifyHandoffTargets, handoffEndpoint, handoffNavUrl };'
].join('\n');
const api = new Function(code)();
const assert = require('assert');

// 2.4 GHz ISM
const ism = api.classifyHandoffTargets(2437);
assert.strictEqual(ism.band, '2g4');
assert.deepStrictEqual(ism.targets.map(t => t.service), ['sniffer', 'elrs', 'esb', 'droneid', 'radar', 'sdr']);
const esbIsm = ism.targets.find(t => t.service === 'esb');
assert.strictEqual(esbIsm.overrides.ESB_BAND_MODE, 'wide');
assert.strictEqual(esbIsm.overrides.ESB_FILTER, undefined);

// Above-ISM 2484..2525 MHz -> ESB OOB + Wide + SDR
const oob = api.classifyHandoffTargets(2495);
assert.strictEqual(oob.band, '2g4');
assert.deepStrictEqual(oob.targets.map(t => t.service), ['esb', 'esb', 'sdr']);
assert.strictEqual(oob.targets[0].overrides.ESB_BAND_MODE, 'oob');
assert.strictEqual(oob.targets[0].overrides.ESB_FILTER, undefined);

// Below-ISM 2350..2400 MHz -> ESB Wide + SDR
const below = api.classifyHandoffTargets(2380);
assert.strictEqual(below.band, '2g4');
assert.deepStrictEqual(below.targets.map(t => t.service), ['esb', 'sdr']);

// 5 GHz UNII -> Sniffer, DroneID 5.8G, Radar 5G, SDR
const g5 = api.classifyHandoffTargets(5745);
assert.strictEqual(g5.band, '5g');
assert.deepStrictEqual(g5.targets.map(t => t.service), ['sniffer', 'droneid', 'radar', 'sdr']);
assert.strictEqual(g5.targets.find(t => t.service === 'droneid').overrides.DRONEID_BAND, '1');
assert.strictEqual(g5.targets.find(t => t.service === 'radar').overrides.RADAR_CHANNEL, '149');

// 6 GHz -> Sniffer 6G, Radar 6G, SDR
const g6 = api.classifyHandoffTargets(6295);
assert.strictEqual(g6.band, '6g');
assert.deepStrictEqual(g6.targets.map(t => t.service), ['sniffer', 'radar', 'sdr']);
assert.strictEqual(g6.targets.find(t => t.service === 'sdr').overrides.SDR_BAND, '2');

// Out of band -> null
assert.strictEqual(api.classifyHandoffTargets(915), null);

// Proxy vs direct URLs
const proxLoc = { pathname: '/svc/spectrum/', protocol: 'http:', hostname: '127.0.0.1' };
assert.strictEqual(api.handoffEndpoint(proxLoc), '../../api/handoff');
assert.strictEqual(api.handoffNavUrl({ redirect_url: '/svc/esb/', spa_port: 57015 }, proxLoc), '/svc/esb/');

const dirLoc = { pathname: '/', protocol: 'http:', hostname: '10.77.0.1' };
assert.strictEqual(api.handoffEndpoint(dirLoc), 'http://10.77.0.1/api/handoff');
assert.strictEqual(api.handoffNavUrl({ redirect_url: '/svc/esb/', spa_port: 57015 }, dirLoc), 'http://10.77.0.1:57015/');
assert.strictEqual(api.handoffNavUrl({ redirect_url: '/', spa_port: 0 }, dirLoc), 'http://10.77.0.1/');
console.log('NODE_HANDOFF_OK');
"""
        run = subprocess.run(['node', '-e', node_test, str(js_path)],
                             capture_output=True, text=True, check=True)
        self.assertIn('NODE_HANDOFF_OK', run.stdout)


if __name__ == '__main__':
    unittest.main()
