#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit and replay tests for w1700k-radard (Wi-Fi / OFDM Micro-Doppler & Motion Sensing)."""
import json
import math
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / 'services' / 'radar' / 'build' / 'host' / 'w1700k-radard'

# IEEE 802.11-2020 17.3.3 L-STF and L-LTF frequency-domain symbols
STF_SUBCARRIERS = {
    -24: 1 + 1j, -20: -1 - 1j, -16: 1 + 1j, -12: -1 - 1j, -8: -1 - 1j, -4: 1 + 1j,
    4: -1 - 1j, 8: -1 - 1j, 12: 1 + 1j, 16: 1 + 1j, 20: 1 + 1j, 24: 1 + 1j,
}
LTF_SEQ = [
    1, 1, -1, -1, 1, 1, -1, 1, -1, 1, 1, 1, 1, 1, 1, -1, -1, 1, 1, -1, 1, -1, 1, 1, 1, 1,
    0, 1, -1, -1, 1, 1, -1, 1, -1, 1, -1, -1, -1, -1, -1, 1, 1, -1, -1, 1, -1, 1, -1, 1, 1, 1, 1,
]
PILOT_K = (-21, -7, 7, 21)
PILOT_BASE = (1, 1, 1, -1)


def _pilot_polarity():
    x = 0x7f
    out = []
    for _ in range(127):
        fb = ((x >> 3) ^ (x >> 6)) & 1
        out.append(-1 if fb else 1)
        x = ((x << 1) | fb) & 0x7f
    return out


POLARITY = _pilot_polarity()


def _conv_encode_half(bits):
    """Rate-1/2 K=7 (133, 171 octal) convolutional encoder."""
    reg = 0
    out = []
    for b in bits:
        reg = ((reg << 1) | (b & 1)) & 0x7f
        # g0 = 133_8 (u, u-2, u-3, u-5, u-6) = 0b1101101; g1 = 171_8 (u, u-1, u-2, u-3, u-6) = 0b1001111
        a = bin(reg & 0b1101101).count('1') & 1
        c = bin(reg & 0b1001111).count('1') & 1
        out.append(a)
        out.append(c)
    return out


def _interleave_bpsk(coded48):
    out = [0] * 48
    for k in range(48):
        i = 3 * (k % 16) + (k // 16)
        out[i] = coded48[k]
    return out


def _ofdm_sym(freq64, cp=16):
    td = np.fft.ifft(freq64) * math.sqrt(64.0)
    return np.concatenate([td[-cp:], td])


def _scramble(bits, seed=0x5d):
    reg = seed & 0x7f
    out = []
    for b in bits:
        s = ((reg >> 3) ^ (reg >> 6)) & 1
        reg = ((reg << 1) | s) & 0x7f
        out.append(b ^ s)
    return out


def make_80211_beacon_20m(ta_bytes=b'\x02\x11\x22\x33\x44\x55'):
    """Generate a valid 20 Msps IEEE 802.11a/g 6 Mbps legacy Beacon PPDU."""
    # 1. L-STF (160 samples)
    f_stf = np.zeros(64, dtype=np.complex64)
    scale = math.sqrt(13.0 / 6.0)
    for k, v in STF_SUBCARRIERS.items():
        f_stf[k & 63] = v * scale
    stf_one = np.fft.ifft(f_stf) * math.sqrt(64.0)
    stf = np.concatenate([stf_one, stf_one, stf_one[:32]])

    # 2. L-LTF (160 samples = 32 GI + 64 + 64)
    f_ltf = np.zeros(64, dtype=np.complex64)
    for idx, val in enumerate(LTF_SEQ):
        k = idx - 26
        f_ltf[k & 63] = float(val)
    ltf_one = np.fft.ifft(f_ltf) * math.sqrt(64.0)
    ltf = np.concatenate([ltf_one[-32:], ltf_one, ltf_one])

    # Minimal 24-byte Beacon MAC header + 12-byte body + 4-byte placeholder FCS = 40 bytes
    psdu = bytearray(40)
    psdu[0] = 0x80  # Management (0), Beacon (8)
    psdu[4:10] = b'\xff\xff\xff\xff\xff\xff'
    psdu[10:16] = ta_bytes
    psdu[16:22] = ta_bytes
    length = len(psdu)

    # 3. L-SIG (24 bits -> 48 coded -> 1 BPSK OFDM symbol)
    sig_bits = [0] * 24
    rate_code = 0xb  # 6 Mbps
    for i in range(4):
        sig_bits[i] = (rate_code >> i) & 1
    for i in range(12):
        sig_bits[5 + i] = (length >> i) & 1
    sig_bits[17] = sum(sig_bits[:17]) & 1
    sig_coded = _interleave_bpsk(_conv_encode_half(sig_bits))

    data_bins = [k & 63 for k in range(-26, 27) if k != 0 and k not in PILOT_K]

    def map_bpsk_sym(coded48, pilot_idx):
        f = np.zeros(64, dtype=np.complex64)
        pol = POLARITY[pilot_idx % 127]
        for pi, pk in enumerate(PILOT_K):
            f[pk & 63] = float(PILOT_BASE[pi] * pol)
        for bi, bval in enumerate(coded48):
            f[data_bins[bi]] = 1.0 if bval else -1.0
        return _ofdm_sym(f, 16)

    lsig = map_bpsk_sym(sig_coded, 0)

    # 4. DATA symbols: 16 SERVICE (0) + 8*length PSDU + 6 tail + pad to multiple of 24
    raw_bits = [0] * 16
    for byte in psdu:
        for b in range(8):
            raw_bits.append((byte >> b) & 1)
    scr = _scramble(raw_bits, seed=0x5d)
    n_pad = (-len(scr) - 6) % 24
    scr += [0] * (6 + n_pad)
    coded = _conv_encode_half(scr)
    data_syms = []
    for si in range(len(coded) // 48):
        inter = _interleave_bpsk(coded[48 * si:48 * (si + 1)])
        data_syms.append(map_bpsk_sym(inter, 1 + si))

    pkt = np.concatenate([stf, ltf, lsig] + data_syms).astype(np.complex64)
    return pkt


def synthesize_dual_rx_capture(path, duration_s, pkt_rate_hz, doppler_hz=0.0, breath_hz=0.0,
                               cfo_hz=18500.0, snr_db=25.0, ta=b'\x02\x11\x22\x33\x44\x55',
                               bursty_gaps=False, outlier_prob=0.0, step_at_s=0.0):
    """Write a compact dual-RX interleaved cf32 20 Msps stream with synthetic packets."""
    fs = 20_000_000.0
    rng = np.random.default_rng(42)
    base_pkt = make_80211_beacon_20m(ta)
    # Scale base packet to ~1500 ADC RMS counts
    base_pkt = base_pkt * (1500.0 / float(np.sqrt(np.mean(np.abs(base_pkt) ** 2))))
    n_pkt = len(base_pkt)
    cfo_rot = np.exp(1j * 2.0 * np.pi * cfo_hz * np.arange(n_pkt) / fs).astype(np.complex64)
    pkt_cfo = base_pkt * cfo_rot
    sig_rms = float(np.sqrt(np.mean(np.abs(pkt_cfo) ** 2)))
    noise_std = sig_rms * (10.0 ** (-snr_db / 20.0)) / math.sqrt(2.0)

    # Stream directly to file in 20,000-sample (1 ms) chunks so memory stays tiny
    chunk_n = 20000
    total_n = int(round(duration_s * fs))
    # Packet schedule (slightly irregular timestamps +-1 ms like real Wi-Fi, or bursty condo gaps)
    pkt_starts = []
    t = 0.02
    while t < duration_s - 0.01:
        if bursty_gaps:
            # Drop 40% of packets + inject 150-350 ms condo contention gaps
            if rng.random() < 0.40:
                t += float(rng.uniform(0.05, 0.25))
                continue
            jitter = float(rng.uniform(-0.005, 0.005))
        else:
            jitter = float(rng.uniform(-0.0008, 0.0008)) if pkt_rate_hz >= 20 else 0.0
        pkt_starts.append(int(round(max(0.001, t + jitter) * fs)))
        t += 1.0 / pkt_rate_hz

    p_idx = 0
    with open(path, 'wb') as f:
        for start in range(0, total_n, chunk_n):
            n = min(chunk_n, total_n - start)
            x0 = (rng.normal(0, noise_std, n) + 1j * rng.normal(0, noise_std, n)).astype(np.complex64)
            x1 = (rng.normal(0, noise_std, n) + 1j * rng.normal(0, noise_std, n)).astype(np.complex64)
            end = start + n
            while p_idx < len(pkt_starts) and pkt_starts[p_idx] + n_pkt < start:
                p_idx += 1
            k = p_idx
            while k < len(pkt_starts) and pkt_starts[k] < end:
                ps = pkt_starts[k]
                ov0 = max(start, ps)
                ov1 = min(end, ps + n_pkt)
                if ov1 > ov0:
                    t_pkt = ps / fs
                    # Completely random per-packet TX/RX LO phase (proves coherent RX1/RX0 cancels it!)
                    rng_p = np.random.default_rng(1000 + k)
                    lo_ph = np.exp(1j * rng_p.uniform(-np.pi, np.pi))
                    # RX0: static direct path; RX1: static path + moving Doppler reflector
                    h0_c = 1.0 * lo_ph
                    h1_static = 0.85 * np.exp(1j * 0.65)
                    if step_at_s > 0.0 and t_pkt >= step_at_s:
                        # Simulate sudden AP TX-chain / power / door-click phase step (DC skirt)
                        h1_static = 0.65 * np.exp(1j * 1.15)
                    if outlier_prob > 0.0 and rng_p.random() < outlier_prob:
                        # Simulate sudden TX beamforming / co-channel collision outlier
                        h1_static = 0.90 * np.exp(1j * rng_p.uniform(-np.pi, np.pi))
                    if doppler_hz != 0.0:
                        dyn = 0.45 * np.exp(1j * 2.0 * np.pi * doppler_hz * t_pkt)
                    elif breath_hz != 0.0:
                        bph = 0.25 * math.sin(2.0 * math.pi * breath_hz * t_pkt)
                        dyn = 0.08 * np.exp(1j * bph)
                    else:
                        dyn = 0.0
                    h1_c = (h1_static + dyn) * lo_ph
                    seg = pkt_cfo[ov0 - ps:ov1 - ps]
                    x0[ov0 - start:ov1 - start] += seg * np.complex64(h0_c)
                    x1[ov0 - start:ov1 - start] += seg * np.complex64(h1_c)
                k += 1
            inter = np.empty(4 * n, dtype=np.float32)
            inter[0::4] = x0.real
            inter[1::4] = x0.imag
            inter[2::4] = x1.real
            inter[3::4] = x1.imag
            inter.tofile(f)


class RadarTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BIN.is_file():
            raise unittest.SkipTest(f'host binary not built: {BIN}')

    def _run_replay(self, path, extra_args=()):
        cmd = [str(BIN), '--band', '5g', '--channel', '36', '--replay', str(path), '--replay-dual', *extra_args]
        res = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=60)
        return json.loads(res.stdout.strip().splitlines()[-1])

    def test_static_channel_still_and_mac_decoded(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'static.cf32'
            synthesize_dual_rx_capture(p, duration_s=1.8, pkt_rate_hz=60.0, doppler_hz=0.0)
            out = self._run_replay(p, ['--doppler-span', '25'])
            self.assertGreaterEqual(out['csi_obs'], 80)
            self.assertGreaterEqual(out['mac_decoded'], 80)
            fr = out['frame']
            self.assertEqual(fr['source_label'], '02:11:22:33:44:55')
            self.assertEqual(fr['csi_mode'], 'ratio')
            self.assertEqual(fr['state'], 'STILL')
            self.assertLess(fr['motion_score'], 12.0)

    def test_positive_and_negative_signed_micro_doppler(self):
        with tempfile.TemporaryDirectory() as td:
            p_pos = Path(td) / 'pos.cf32'
            synthesize_dual_rx_capture(p_pos, duration_s=2.0, pkt_rate_hz=80.0, doppler_hz=+12.0)
            out_pos = self._run_replay(p_pos, ['--doppler-span', '25'])
            fr_pos = out_pos['frame']
            self.assertIn(fr_pos['state'], ('MOTION', 'ACTIVE'))
            self.assertAlmostEqual(fr_pos['peak_doppler_hz'], 12.0, delta=1.2)
            self.assertGreater(fr_pos['peak_vel_ms'], 0.25)

            p_neg = Path(td) / 'neg.cf32'
            synthesize_dual_rx_capture(p_neg, duration_s=2.0, pkt_rate_hz=80.0, doppler_hz=-15.0)
            out_neg = self._run_replay(p_neg, ['--doppler-span', '25'])
            fr_neg = out_neg['frame']
            self.assertIn(fr_neg['state'], ('MOTION', 'ACTIVE'))
            self.assertAlmostEqual(fr_neg['peak_doppler_hz'], -15.0, delta=1.2)
            self.assertLess(fr_neg['peak_vel_ms'], -0.35)

    def test_condo_noisy_bursty_static_stays_still(self):
        """Low-SNR (11 dB) bursty/gapped static condo AP with 8% collision/beamforming outliers must stay STILL."""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'condo_static.cf32'
            synthesize_dual_rx_capture(
                p, duration_s=2.4, pkt_rate_hz=50.0, doppler_hz=0.0,
                snr_db=11.0, bursty_gaps=True, outlier_prob=0.08,
            )
            out = self._run_replay(p, ['--doppler-span', '25'])
            fr = out['frame']
            self.assertEqual(fr['state'], 'STILL')
            self.assertLess(fr['motion_score'], 12.0)

    def test_condo_step_change_dc_skirt_rejected(self):
        """A sudden static AP phase/gain step (DC-skirt transient) on a 9.8 Hz beacon must stay STILL."""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'step.cf32'
            synthesize_dual_rx_capture(
                p, duration_s=2.6, pkt_rate_hz=9.77, doppler_hz=0.0,
                snr_db=35.0, step_at_s=1.2,
            )
            out = self._run_replay(p, ['--doppler-span', '25'])
            fr = out['frame']
            self.assertEqual(fr['state'], 'STILL')
            self.assertLess(fr['motion_score'], 12.0)

    def test_calm_breathing_pc1_detection(self):
        """A calm 7.5 BPM (0.125 Hz) chest oscillation on a 10 Hz beacon is detected cleanly."""
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'breath.cf32'
            synthesize_dual_rx_capture(
                p, duration_s=12.0, pkt_rate_hz=10.0, doppler_hz=0.0,
                breath_hz=0.125, snr_db=35.0,
            )
            out = self._run_replay(p, ['--doppler-span', '25'])
            fr = out['frame']
            self.assertEqual(fr['state'], 'STILL')
            self.assertAlmostEqual(fr['breath_bpm'], 7.5, delta=1.2)
            self.assertGreater(fr['breath_conf'], 0.35)

    def test_demo_http_control_and_sse(self):
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        s.close()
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
            self.assertEqual(st['state'], 'demo')
            with urllib.request.urlopen(url + '/', timeout=2) as r:
                html = r.read().decode()
                self.assertIn('Micro-Doppler', html)
                self.assertIn('hub-link', html)
            req = urllib.request.Request(
                url + '/api/control',
                data=json.dumps({'band': 0, 'channel': 6, 'doppler_span_hz': 50}).encode(),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with urllib.request.urlopen(req, timeout=2) as r:
                st2 = json.loads(r.read().decode())
                self.assertEqual(st2['config']['band'], 0)
                self.assertEqual(st2['config']['channel'], 6)
                self.assertAlmostEqual(st2['config']['freq_mhz'], 2437.0)
                self.assertAlmostEqual(st2['config']['doppler_span_hz'], 50.0)
            # Out-of-band channel must be rejected with HTTP 400 and leave config unchanged
            bad_req = urllib.request.Request(
                url + '/api/control',
                data=json.dumps({'band': 0, 'channel': 149}).encode(),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_req, timeout=2)
            self.assertEqual(ctx.exception.code, 400)
            with urllib.request.urlopen(url + '/api/status', timeout=2) as r:
                st3 = json.loads(r.read().decode())
                self.assertEqual(st3['config']['channel'], 6)
            # Oversized POST body must be rejected with HTTP 413 instead of truncating
            huge = urllib.request.Request(
                url + '/api/control',
                data=(b'{"pad":"' + b'x' * 5000 + b'"}'),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx413:
                urllib.request.urlopen(huge, timeout=2)
            self.assertEqual(ctx413.exception.code, 413)
            # Switch to Range mode and verify SSE /events delivers range frames with multi-AP demo
            req_rng = urllib.request.Request(
                url + '/api/control',
                data=json.dumps({'sense_mode': 1}).encode(),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with urllib.request.urlopen(req_rng, timeout=2) as r:
                self.assertEqual(json.loads(r.read().decode())['config']['sense_mode'], 1)
            # SSE stream delivers framed JSON updates in Range mode and cleans up client count on disconnect
            got_frame = None
            with urllib.request.urlopen(url + '/events', timeout=4) as r:
                deadline = time.monotonic() + 4.0
                while time.monotonic() < deadline:
                    line = r.readline().decode(errors='replace').strip()
                    if line.startswith('data: '):
                        fr = json.loads(line[6:])
                        if fr.get('sense_mode') == 'range':
                            got_frame = fr
                            break
            self.assertIsNotNone(got_frame, 'no SSE range frame received from /events')
            self.assertIn('seq', got_frame)
            self.assertEqual(got_frame['breath_bpm'], 0.0)
            self.assertEqual(got_frame['heart_bpm'], 0.0)
            self.assertGreaterEqual(got_frame['monitored_count'], 1)
            for _ in range(30):
                with urllib.request.urlopen(url + '/api/status', timeout=2) as r:
                    st4 = json.loads(r.read().decode())
                if st4['clients'] == 0:
                    break
                time.sleep(0.05)
            self.assertEqual(st4['clients'], 0)
        finally:
            proc.terminate()
            rc = proc.wait(timeout=5)
        self.assertEqual(rc, 0)

    def test_radar_script_args_and_cli_validation(self):
        script = ROOT / 'platform' / 'rootfs' / 'overlay' / 'usr' / 'sbin' / 'w1700k-radar'
        with tempfile.TemporaryDirectory() as td:
            conf = Path(td) / 'radar.conf'
            net = Path(td) / 'network.conf'
            conf.write_text('RADAR_BAND=5g\nRADAR_CHANNEL=36\nRADAR_MODE=range\n')
            net.write_text('EXPORT_ADDRESS=10.77.0.1/24\n')
            env = os.environ.copy()
            env['W1700K_RADAR_CONF'] = str(conf)
            env['W1700K_NETWORK_CONF'] = str(net)
            out = subprocess.check_output(['sh', str(script), 'args'], text=True, env=env).splitlines()
            self.assertIn('--mode', out)
            self.assertEqual(out[out.index('--mode') + 1], 'range')
        res = subprocess.run(
            [str(BIN), '--band', '2g4', '--channel', '149', '--demo'],
            capture_output=True, text=True, timeout=5,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('invalid --channel', res.stderr)
        help_out = subprocess.check_output([str(BIN), '--help'], text=True, timeout=5)
        self.assertIn('--mode', help_out)


if __name__ == '__main__':
    unittest.main()
