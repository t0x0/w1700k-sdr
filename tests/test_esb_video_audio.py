#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit & E2E tests for T2-04: ESB Video TDM Audio (254->1 / A5A5A5A5) &
Datasheet-2.4G GFSK Audio Inspector/Decoder in w1700k-esb-videod."""
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import wave

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / 'services/esb-video/src'
BIN = ROOT / 'services/esb-video/build/host/w1700k-esb-videod'
WEB_HTML = ROOT / 'services/esb-video/web/index.html'

IMA_STEP = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17,
    19, 21, 23, 25, 28, 31, 34, 37, 41, 45,
    50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
    130, 143, 157, 173, 190, 209, 230, 253, 279, 307,
    337, 371, 408, 449, 494, 544, 598, 658, 724, 796,
    876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
    2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358,
    5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899,
    15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
]
IMA_IDX = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8]


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def http_req(url, method='GET', body=None):
    req = urllib.request.Request(url, data=body, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def make_sine(n, freq_hz, sr=8000.0, amp=16000.0):
    return [int(round(math.sin(2.0 * math.pi * freq_hz * i / sr) * amp)) for i in range(n)]


def encode_ima_adpcm(samples):
    pred = 0
    idx = 0
    nibbles = []
    for s in samples:
        diff = s - pred
        code = 0
        if diff < 0:
            code = 8
            diff = -diff
        step = IMA_STEP[idx]
        delta = step >> 3
        if diff >= step:
            code |= 4
            diff -= step
            delta += step
        if diff >= (step >> 1):
            code |= 2
            diff -= step >> 1
            delta += step >> 1
        if diff >= (step >> 2):
            code |= 1
            delta += step >> 2
        pred = max(-32768, min(32767, pred - delta if (code & 8) else pred + delta))
        idx = max(0, min(88, idx + IMA_IDX[code]))
        nibbles.append(code)
    out = bytearray()
    for i in range(0, len(nibbles) - 1, 2):
        out.append(nibbles[i] | (nibbles[i + 1] << 4))
    return bytes(out)


def encode_ulaw(samples):
    out = bytearray()
    for s in samples:
        sign = 0x80 if s < 0 else 0
        mag = min(32635, abs(s)) + 0x84
        exp = 7
        mask = 0x4000
        while (mag & mask) == 0 and exp > 0:
            exp -= 1
            mask >>= 1
        mant = (mag >> (exp + 3)) & 0x0f
        out.append((~(sign | (exp << 4) | mant)) & 0xff)
    return bytes(out)


def encode_pcm_u8(samples):
    return bytes(max(0, min(255, (s >> 8) + 128)) for s in samples)


def snr_and_corr(ref, dec):
    n = min(len(ref), len(dec))
    assert n > 0
    sig = sum(r * r for r in ref[:n])
    err = sum((ref[i] - dec[i]) ** 2 for i in range(n))
    snr = 120.0 if err == 0 else 10.0 * math.log10(sig / err)
    xy = sum(ref[i] * dec[i] for i in range(n))
    xx = sum(ref[i] * ref[i] for i in range(n))
    yy = sum(dec[i] * dec[i] for i in range(n))
    corr = xy / (math.sqrt(xx * yy) + 1e-12)
    return snr, corr


def build_pcap_records(records):
    """Build classic LE DLT_USER0 (147) PCAP stream from [(ts_float, frame_bytes), ...]."""
    out = bytearray(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147))
    for ts, frame in records:
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        out += struct.pack('<IIII', sec, usec, len(frame), len(frame))
        out += frame
    return bytes(out)


def esb_frame(addr5, ch, flags, payload):
    hdr = struct.pack('<BBBBBbbBHH', 0x01, ch, 5, flags, 0, -68, -95, 0x02, 0x1234, len(payload))
    return hdr + addr5 + b'\x00' + payload


def build_video_plus_tdm_audio_records():
    """Return (records, ref_ima_samples, ref_ulaw_samples, ref_u8_samples)."""
    recs = []
    ts = 3000.0

    # 1. Valid 17-row 480x272 4:2:0 JPEG frame on 56:95:a9:a9:cc..cf (/38)
    row = bytes([0x28, 0xA2, 0x8A, 0x00]) * 30
    scan = bytearray([0x5a, 0x5a, 0x5a, 0x5a, 0x45, 0xba, 0x00, 0xff, 0xf0, 0xc3])
    for r in range(17):
        if r > 0:
            scan += bytes([0xFF, 0xD0 + ((r - 1) % 8)])
        scan += row
    scan += bytes([0xFF, 0xD9])
    total_pkts = (len(scan) + 30) // 31
    for i in range(total_pkts):
        chunk = bytearray(31)
        part = scan[i * 31:(i + 1) * 31]
        chunk[:len(part)] = part
        addr = bytes([0x56, 0x95, 0xa9, 0xa9, 0xcc + (i & 3)])
        recs.append((ts, esb_frame(addr, 20 + (i % 5), 0x33, bytes([1 + (i % 254)]) + bytes(chunk))))
        ts += 0.0005

    # Interleaved TDM audio burst (A5A5A5A5 + 8 IMA-ADPCM packets wrapping seq 254 -> 1..7) on same TX
    ref_ima = make_sine(8 * 31 * 2, 440.0, 8000.0, 16000.0)
    ima_raw = encode_ima_adpcm(ref_ima)
    addr_vid = bytes([0x56, 0x95, 0xa9, 0xa9, 0xcc])
    recs.append((ts, esb_frame(addr_vid, 20, 0x33, bytes([253, 0xa5, 0xa5, 0xa5, 0xa5]) + bytes(27))))
    ts += 0.001
    seqs = [254, 1, 2, 3, 4, 5, 6, 7]
    for k, sq in enumerate(seqs):
        recs.append((ts, esb_frame(addr_vid, 20, 0x33, bytes([sq]) + ima_raw[k * 31:(k + 1) * 31])))
        ts += 0.001

    # 2. Second TX sending G.711 u-law TDM audio burst across 254 -> 1 on 12:34:56:78:10/38
    ref_ulaw = make_sine(8 * 31, 660.0, 8000.0, 17000.0)
    ulaw_raw = encode_ulaw(ref_ulaw)
    addr_u = bytes([0x12, 0x34, 0x56, 0x78, 0x10])
    recs.append((ts, esb_frame(addr_u, 32, 0x33, bytes([253, 0xa5, 0xa5, 0xa5, 0xa5]) + bytes(27))))
    ts += 0.001
    for k, sq in enumerate(seqs):
        recs.append((ts, esb_frame(addr_u, 32, 0x33, bytes([sq]) + ulaw_raw[k * 31:(k + 1) * 31])))
        ts += 0.001

    # 3. Standalone 2.4G GFSK ESB audio stream (1-byte monotonic seq + 31B PCM U8) on aa:bb:cc:dd:01
    ref_u8 = make_sine(10 * 31, 520.0, 8000.0, 16000.0)
    u8_raw = encode_pcm_u8(ref_u8)
    addr_esb = bytes([0xaa, 0xbb, 0xcc, 0xdd, 0x01])
    for k in range(10):
        pl = bytes([10 + k]) + u8_raw[k * 31:(k + 1) * 31]
        recs.append((ts, esb_frame(addr_esb, 48, 0x1b, pl)))  # ESB NO_ACK + CRC16 + dBm
        ts += 0.002

    # 4. Logitech HID packets (must be ignored by audio inspector) + malformed/truncated frames
    hid = bytes.fromhex('014f051303c9a10260aa05004a579fff0800004000219f')
    for _ in range(6):
        recs.append((ts, hid))
        ts += 0.001
    recs.append((ts, b'\x01\x02\x03'))  # truncated < 18B header
    ts += 0.001
    recs.append((ts, esb_frame(addr_esb, 48, 0x1b, b'\x01')))  # 1-byte tiny payload
    ts += 0.12
    # Trailing sync marker to flush video EOI reorder window
    recs.append((ts, esb_frame(addr_vid, 20, 0x33, bytes([200, 0xa5, 0xa5, 0xa5, 0xa5]) + bytes(27))))

    return recs, ref_ima, ref_ulaw, ref_u8


class EsbVideoAudioCUnitTest(unittest.TestCase):
    def test_c_harness_asan_ubsan_and_strict_os_stack(self):
        cc = os.environ.get('CC', 'gcc')
        sources = [
            str(ROOT / 'tests/esb_video_audio_check.c'),
            str(SRC_DIR / 'esbv_pcap.c'),
            str(SRC_DIR / 'esbv_audio.c'),
        ]
        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-aud-') as td:
            # 1. Strict -Os -Wall -Wextra -Werror -Wstack-usage=16384
            bin_os = Path(td) / 'check_os'
            r1 = subprocess.run(
                [cc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                 '-Wstack-usage=16384', '-fno-strict-aliasing',
                 f'-I{SRC_DIR}', *sources, '-lm', '-lpthread', '-o', str(bin_os)],
                capture_output=True, text=True,
            )
            self.assertEqual(r1.returncode, 0, f'-Os compile failed:\n{r1.stderr}')
            run1 = subprocess.run([str(bin_os)], capture_output=True, text=True, timeout=20)
            self.assertEqual(run1.returncode, 0, f'-Os run failed:\n{run1.stderr}\n{run1.stdout}')
            self.assertIn('4/4 audio test groups passed', run1.stdout)

            # 2. ASAN + UBSAN
            bin_san = Path(td) / 'check_san'
            r2 = subprocess.run(
                [cc, '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined',
                 '-fno-omit-frame-pointer', '-Wall', '-Wextra', '-Werror',
                 f'-I{SRC_DIR}', *sources, '-lm', '-lpthread', '-o', str(bin_san)],
                capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 0, f'ASAN compile failed:\n{r2.stderr}')
            run2 = subprocess.run([str(bin_san)], capture_output=True, text=True, timeout=20)
            self.assertEqual(run2.returncode, 0, f'ASAN run failed:\n{run2.stderr}\n{run2.stdout}')
            self.assertIn('4/4 audio test groups passed', run2.stdout)


class EsbVideoAudioE2ETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.check_call([sys.executable, str(ROOT / 'services/esb-video/build.py'), 'host'])
        assert BIN.is_file()

    def test_spa_hygiene_and_js_syntax(self):
        html = WEB_HTML.read_text(encoding='utf-8')
        self.assertNotIn('innerHTML', html)
        self.assertNotIn('http://', html)
        self.assertNotIn('https://', html)
        self.assertIn('./api/audio/pcm', html)
        self.assertIn('AudioContext', html)
        m = re.search(r'<script>(.*)</script>', html, re.S)
        self.assertIsNotNone(m)
        if shutil.which('node'):
            with tempfile.NamedTemporaryFile('w', suffix='.js') as f:
                f.write(m.group(1))
                f.flush()
                res = subprocess.run(['node', '--check', f.name], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)

    def test_unix_socket_mixed_video_and_tdm_audio_e2e(self):
        recs, ref_ima, ref_ulaw, ref_u8 = build_video_plus_tdm_audio_records()
        initial_blob = build_pcap_records(recs)
        port = free_port()

        # Prepare live follow-on packet (extra 31B u-law chunk on 12:34:56:78:10/38)
        extra_samples = make_sine(31, 660.0, 8000.0, 17000.0)
        extra_ulaw = encode_ulaw(extra_samples)
        addr_u = bytes([0x12, 0x34, 0x56, 0x78, 0x10])
        live_pkt_1 = esb_frame(addr_u, 32, 0x33, bytes([253, 0xa5, 0xa5, 0xa5, 0xa5]) + bytes(27))
        live_pkt_2 = esb_frame(addr_u, 32, 0x33, bytes([254]) + extra_ulaw)
        live_blob = (
            struct.pack('<IIII', 3002, 0, len(live_pkt_1), len(live_pkt_1)) + live_pkt_1 +
            struct.pack('<IIII', 3002, 1000, len(live_pkt_2), len(live_pkt_2)) + live_pkt_2
        )

        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-aud-e2e-') as td:
            sock_path = Path(td) / 'esb.sock'
            stop_ev = threading.Event()
            send_live_ev = threading.Event()

            ln = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            ln.bind(str(sock_path))
            ln.listen(4)
            ln.settimeout(0.2)

            def feed_unix():
                while not stop_ev.is_set():
                    try:
                        conn, _ = ln.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        try:
                            conn.sendall(initial_blob)
                            sent_extra = False
                            while not stop_ev.is_set():
                                if not sent_extra and send_live_ev.is_set():
                                    conn.sendall(live_blob)
                                    sent_extra = True
                                time.sleep(0.02)
                        except OSError:
                            pass

            t = threading.Thread(target=feed_unix, daemon=True)
            t.start()

            proc = subprocess.Popen(
                [str(BIN), '-source', f'unix://{sock_path}', '-listen', f'127.0.0.1:{port}'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                base = f'http://127.0.0.1:{port}'
                vid_id = '56:95:a9:a9:cc/38'
                ulaw_id = '12:34:56:78:10/38'
                u8_id = 'aa:bb:cc:dd:00/38'

                # Wait until video frame decoded AND all 3 audio streams present
                audio_meta = None
                for _ in range(80):
                    try:
                        c1, _, b1 = http_req(base + '/api/snapshot')
                        c2, _, b2 = http_req(base + '/api/audio')
                        if c1 == 200 and c2 == 200:
                            sn = json.loads(b1.decode())
                            am = json.loads(b2.decode())
                            vmap = sn.get('video', {})
                            streams = {s['id']: s for s in am.get('streams', [])}
                            if (vmap.get(vid_id, {}).get('frames_decoded', 0) >= 1 and
                                    vid_id in streams and ulaw_id in streams and u8_id in streams):
                                audio_meta = (sn, streams)
                                break
                    except Exception:
                        pass
                    time.sleep(0.05)

                self.assertIsNotNone(audio_meta, 'timed out waiting for mixed video + 3 audio streams')
                snap, streams = audio_meta

                # 1. Video frame decoding remains 100% intact
                q_vid = urllib.parse.quote(vid_id, safe='')
                code, hdrs, jpg = http_req(f'{base}/api/video/frame.jpg?device_id={q_vid}')
                self.assertEqual(code, 200)
                self.assertTrue(jpg.startswith(b'\xff\xd8') and jpg.endswith(b'\xff\xd9'))

                # 2. Metadata & auto-detected codecs + HID excluded
                self.assertNotIn('4a:57:9f:ff:08', streams)
                self.assertEqual(streams[vid_id]['source_kind'], 'tdm_audio')
                self.assertEqual(streams[vid_id]['codec_guess'], 'ima_adpcm')
                self.assertGreater(streams[vid_id]['rms_level'], 0.15)
                self.assertEqual(streams[vid_id]['len_histogram'].get('31'), 8)

                self.assertEqual(streams[ulaw_id]['source_kind'], 'tdm_audio')
                self.assertEqual(streams[ulaw_id]['codec_guess'], 'ulaw')

                self.assertEqual(streams[u8_id]['source_kind'], 'esb_audio')
                self.assertTrue(streams[u8_id]['seq_header_detected'])
                self.assertEqual(streams[u8_id]['codec_guess'], 'pcm_u8')

                # Snapshot also includes audio dict
                self.assertIn(vid_id, snap.get('audio', {}))
                self.assertIn(u8_id, snap.get('audio', {}))

                # 3. Decoded PCM fidelity (SNR & correlation) for all 3 streams
                for sid, req_codec, expected_codec, ref, min_snr in (
                    (vid_id, 'auto', 'ima_adpcm', ref_ima, 25.0),
                    (vid_id, 'ima_adpcm', 'ima_adpcm', ref_ima, 25.0),
                    (ulaw_id, 'auto', 'ulaw', ref_ulaw, 35.0),
                    (u8_id, 'auto', 'pcm_u8', ref_u8, 35.0),
                ):
                    qs = urllib.parse.quote(sid, safe='')
                    code, hdrs, raw_pcm = http_req(f'{base}/api/audio/pcm?stream={qs}&codec={req_codec}')
                    self.assertEqual(code, 200)
                    self.assertEqual(hdrs.get('X-Audio-Codec'), expected_codec)
                    self.assertIn('audio/L16', hdrs.get('Content-Type', ''))
                    dec = list(struct.unpack(f'<{len(raw_pcm) // 2}h', raw_pcm))
                    self.assertEqual(len(dec), len(ref), f'{sid} ({req_codec}) sample count mismatch')
                    skip = 16 if expected_codec == 'ima_adpcm' else 0
                    snr, corr = snr_and_corr(ref[skip:], dec[skip:])
                    self.assertGreater(snr, min_snr, f'{sid} ({req_codec}) SNR={snr:.1f} dB')
                    self.assertGreater(corr, 0.99, f'{sid} ({req_codec}) corr={corr:.4f}')

                # 4. WAV format returns valid RIFF/WAVE playable file
                q_u = urllib.parse.quote(ulaw_id, safe='')
                code, hdrs, wav_bytes = http_req(f'{base}/api/audio/pcm?stream={q_u}&codec=ulaw&format=wav&rate=16000')
                self.assertEqual(code, 200)
                self.assertEqual(hdrs.get('Content-Type'), 'audio/wav')
                with wave.open(io.BytesIO(wav_bytes), 'rb') as wf:
                    self.assertEqual(wf.getnchannels(), 1)
                    self.assertEqual(wf.getsampwidth(), 2)
                    self.assertEqual(wf.getframerate(), 16000)
                    self.assertEqual(wf.getnframes(), len(ref_ulaw))

                # 5. Delta polling with `since` + live continuous PCM streaming (`live=1`)
                code, hdrs, _ = http_req(f'{base}/api/audio/pcm?stream={q_u}&codec=ulaw')
                seq0 = int(hdrs['X-Audio-Seq'])
                code, _, empty_body = http_req(f'{base}/api/audio/pcm?stream={q_u}&codec=ulaw&since={seq0}')
                self.assertEqual(code, 200)
                self.assertEqual(empty_body, b'')

                # Open live=1 stream starting at seq0, then push extra live packet
                live_url = f'{base}/api/audio/pcm?stream={q_u}&codec=ulaw&since={seq0}&live=1'
                with urllib.request.urlopen(live_url, timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn('audio/L16', r.headers.get('Content-Type', ''))
                    send_live_ev.set()
                    chunk = r.read(len(extra_samples) * 2)
                    self.assertEqual(len(chunk), len(extra_samples) * 2)
                    dec_live = list(struct.unpack(f'<{len(extra_samples)}h', chunk))
                    snr_l, corr_l = snr_and_corr(extra_samples, dec_live)
                    self.assertGreater(snr_l, 35.0)
                    self.assertGreater(corr_l, 0.99)

                # 6. Strict validation errors (400 / 404)
                for bad_url, expected_code in (
                    (f'{base}/api/audio/pcm', 400),
                    (f'{base}/api/audio/pcm?stream=missing', 404),
                    (f'{base}/api/audio?stream=missing', 404),
                    (f'{base}/api/audio/pcm?stream={q_u}&codec=bogus', 400),
                    (f'{base}/api/audio/pcm?stream={q_u}&format=mp3', 400),
                    (f'{base}/api/audio/pcm?stream={q_u}&rate=999999', 400),
                    (f'{base}/api/audio/pcm?stream={q_u}&hdr_skip=99', 400),
                    (f'{base}/api/audio/pcm?stream={q_u}&since=abc', 400),
                    (f'{base}/api/audio/pcm?stream={q_u}&since=-1', 400),
                    (f'{base}/api/audio/pcm?stream={q_u}&since=999999999999999999999999999', 400),
                    (f'{base}/api/audio/pcm?stream={q_u}&format=wav&live=1', 400),
                ):
                    code, _, _ = http_req(bad_url)
                    self.assertEqual(code, expected_code, bad_url)

                # 7. POST /api/reset clears audio streams cleanly
                code, _, _ = http_req(f'{base}/api/reset', method='POST')
                self.assertEqual(code, 200)
                code, _, b_after = http_req(f'{base}/api/audio')
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(b_after.decode())['streams'], [])
            finally:
                stop_ev.set()
                ln.close()
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
                t.join(timeout=2)


if __name__ == '__main__':
    unittest.main()
