#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit and end-to-end integration tests for native C11 w1700k-esb-videod (services/esb-video/)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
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

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / 'services/esb-video/build/host/w1700k-esb-videod'
SRC_DIR = ROOT / 'services/esb-video/src'
ESB_VIDEO_SCRIPT = ROOT / 'platform/rootfs/overlay/usr/sbin/w1700k-esb-video'


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def http_req(url, method='GET', body=None, headers=None):
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def build_pcap_stream(frames, base_ts=1000.0, step_s=0.000161):
    """Encode a list of raw 18B+ ESB frames as a classic LE PCAP DLT_USER0 stream."""
    out = bytearray(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147))
    for i, f in enumerate(frames):
        ts = base_ts + i * step_s
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        out += struct.pack('<IIII', sec, usec, len(f), len(f))
        out += f
    return bytes(out)


def build_synthetic_video_frames():
    """Build one complete valid 17-row 480x272 native-257b (flags=0x33) JPEG frame + HID frames."""
    # 30 neutral 4:2:0 MCUs (120 bytes per row)
    row = bytes([0x28, 0xA2, 0x8A, 0x00]) * 30
    scan = bytearray([0x5a, 0x5a, 0x5a, 0x5a, 0x45, 0xba, 0x00, 0xff, 0xf0, 0xc3])
    for r in range(17):
        if r > 0:
            scan += bytes([0xFF, 0xD0 + ((r - 1) % 8)])
        scan += row
    scan += bytes([0xFF, 0xD9])

    frames = []
    # Split scan into 31-byte chunks with 18B ESB header (flags=0x33) rotating 4 pipes cc..cf
    total_pkts = (len(scan) + 30) // 31
    for i in range(total_pkts):
        chunk = bytearray(31)
        part = scan[i * 31:(i + 1) * 31]
        chunk[:len(part)] = part
        ch = 20 + (i % 5)
        pipe = 0xcc + (i & 3)
        hdr = bytes([
            0x01, ch, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
            0x12, 0x34, 0x20, 0x00,
            0x56, 0x95, 0xa9, 0xa9, pipe, 0x00,
        ])
        frames.append(hdr + bytes([1 + (i % 254)]) + bytes(chunk))

    # Add an audio marker + second video start to ensure EOI frame flushes cleanly through reorder window
    aud_hdr = bytes([
        0x01, 20, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
        0x12, 0x34, 0x20, 0x00, 0x56, 0x95, 0xa9, 0xa9, 0xcc, 0x00,
    ])
    frames.append(aud_hdr + bytes([100, 0xa5, 0xa5, 0xa5, 0xa5]) + bytes(27))

    # Mix in 10 Logitech Unifying HID packets on ch 79 (must be filtered out by default)
    hid1 = bytes.fromhex('014f051303c9a10260aa05004a579fff0800004000219f')
    hid2 = bytes.fromhex('014f051303caa10259f800004a579fff0800')
    for i in range(10):
        frames.append(hid1 if (i % 2 == 0) else hid2)
    return frames


def parse_jpeg_sof0(jpg):
    if len(jpg) < 20 or jpg[:2] != b'\xff\xd8' or jpg[-2:] != b'\xff\xd9':
        return None
    i = 2
    while i + 4 <= len(jpg):
        if jpg[i] != 0xff:
            return None
        while i < len(jpg) and jpg[i] == 0xff:
            i += 1
        marker = jpg[i]
        i += 1
        if marker in (0xd9, 0xda):
            break
        seg_len = (jpg[i] << 8) | jpg[i + 1]
        if marker == 0xc0 and seg_len >= 9:
            h = (jpg[i + 3] << 8) | jpg[i + 4]
            w = (jpg[i + 5] << 8) | jpg[i + 6]
            return (w, h)
        i += seg_len
    return None


class EsbVideoCUnitTest(unittest.TestCase):
    def test_c_unit_suite_strict_os_werror(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-c-') as td:
            out = Path(td) / 'esb_video_check'
            cc = os.environ.get('CC', 'gcc')
            cmd = [
                cc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                '-Wstack-usage=16384', '-fno-strict-aliasing',
                f'-I{SRC_DIR}',
                str(ROOT / 'tests/esb_video_check.c'),
                str(SRC_DIR / 'esbv_pcap.c'),
                str(SRC_DIR / 'esbv_classifier.c'),
                str(SRC_DIR / 'esbv_jpeg.c'),
                str(SRC_DIR / 'esbv_video.c'),
                str(SRC_DIR / 'esbv_audio.c'),
                str(SRC_DIR / 'esbv_source.c'),
                str(SRC_DIR / 'esbv_http.c'),
                '-lm', '-lpthread', '-o', str(out),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f'compile failed:\n{res.stderr}')
            run = subprocess.run([str(out)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, f'C tests failed:\n{run.stderr}\n{run.stdout}')
            self.assertIn('8/8 test groups passed', run.stdout)


class EsbVideoDaemonTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.check_call([sys.executable, str(ROOT / 'services/esb-video/build.py'), 'host'])
        assert BIN.is_file()

    def test_shell_script_syntax(self):
        res = subprocess.run(['sh', '-n', str(ESB_VIDEO_SCRIPT)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_unix_socket_api_sse_mjpeg_status_and_reset(self):
        port = free_port()
        frames = build_synthetic_video_frames()
        pcap_blob = build_pcap_stream(frames, base_ts=2000.0, step_s=0.0005)
        # Append a trailing dummy frame +0.1s later to push EOI past the 35ms reorder window
        tail_hdr = bytes([
            0x01, 20, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
            0x12, 0x34, 0x20, 0x00, 0x56, 0x95, 0xa9, 0xa9, 0xcc, 0x00,
        ])
        tail_rec = struct.pack('<IIII', 2001, 0, 50, 50) + tail_hdr + bytes([200, 0xa5, 0xa5, 0xa5, 0xa5]) + bytes(27)
        pcap_blob += tail_rec

        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-') as td:
            sock_path = Path(td) / 'esb.sock'
            status_path = Path(td) / 'run' / 'status.json'
            stop_srv = threading.Event()

            ln = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            ln.bind(str(sock_path))
            ln.listen(4)
            ln.settimeout(0.2)

            def feed_unix():
                while not stop_srv.is_set():
                    try:
                        conn, _ = ln.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        try:
                            conn.sendall(pcap_blob)
                            while not stop_srv.is_set():
                                time.sleep(0.05)
                        except OSError:
                            pass

            t = threading.Thread(target=feed_unix, daemon=True)
            t.start()

            proc = subprocess.Popen(
                [str(BIN),
                 '-source', f'unix://{sock_path}',
                 '-listen', f'127.0.0.1:{port}',
                 '-status-file', str(status_path)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                base = f'http://127.0.0.1:{port}'
                snap = None
                for _ in range(80):
                    try:
                        code, _, body = http_req(base + '/api/snapshot')
                        if code == 200:
                            data = json.loads(body.decode())
                            vmap = data.get('video', {})
                            if data.get('devices') and any(v.get('frames_decoded', 0) >= 1 for v in vmap.values()):
                                snap = data
                                break
                    except Exception:
                        pass
                    time.sleep(0.05)

                self.assertIsNotNone(snap, 'timed out waiting for decoded video frame')
                self.assertTrue(snap['source']['connected'])
                self.assertEqual(snap['source']['mode'], 'unix')
                self.assertEqual(snap['source']['link_type'], 147)
                self.assertEqual(len(snap['devices']), 1)
                dev = snap['devices'][0]
                self.assertEqual(dev['id'], '56:95:a9:a9:cc/38')
                self.assertEqual(dev['display_addr'], '56:95:a9:a9:cc..cf')
                self.assertTrue(dev['is_video_tx'])
                self.assertEqual(snap['stats']['filtered_hid_devices'], 1)

                # /api/snapshot?all=true includes both video TX and HID
                code, _, body = http_req(base + '/api/snapshot?all=true')
                self.assertEqual(code, 200)
                snap_all = json.loads(body.decode())
                self.assertEqual(len(snap_all['devices']), 2)

                # /api/health & CORS OPTIONS
                code, hdrs, body = http_req(base + '/api/health')
                self.assertEqual(code, 200)
                self.assertEqual(hdrs.get('Access-Control-Allow-Origin'), '*')
                self.assertTrue(json.loads(body.decode())['ok'])
                code, _, _ = http_req(base + '/api/snapshot', method='OPTIONS')
                self.assertEqual(code, 204)

                # Embedded zero-CDN SPA
                code, hdrs, body = http_req(base + '/')
                self.assertEqual(code, 200)
                html = body.decode()
                self.assertIn('ESB 2.4 GHz Video TX Monitor', html)
                self.assertNotIn('https://', html)
                self.assertNotIn('http://', html)

                # /api/packets default filters HID out; device_id query works URL-encoded
                code, _, body = http_req(base + '/api/packets?limit=50')
                self.assertEqual(code, 200)
                pkts = json.loads(body.decode())
                self.assertGreater(len(pkts), 0)
                self.assertTrue(all(p['address'] != '4a:57:9f:ff:08' for p in pkts))

                qdev = urllib.parse.quote('56:95:a9:a9:cc/38', safe='')
                code, _, body = http_req(f'{base}/api/packets?device_id={qdev}&limit=10')
                self.assertEqual(code, 200)
                self.assertGreater(len(json.loads(body.decode())), 0)

                # /api/video/frame.jpg default 480x272 and custom 640x480
                code, hdrs, jpg = http_req(f'{base}/api/video/frame.jpg?device_id={qdev}')
                self.assertEqual(code, 200)
                self.assertEqual(hdrs.get('Content-Type'), 'image/jpeg')
                self.assertEqual(parse_jpeg_sof0(jpg), (480, 272))

                code, _, jpg_custom = http_req(
                    f'{base}/api/video/frame.jpg?device_id={qdev}&w=640&h=480&dri=40&q=75'
                )
                self.assertEqual(code, 200)
                self.assertEqual(parse_jpeg_sof0(jpg_custom), (640, 480))

                # Missing device_id -> 400; unknown device -> 404
                code, _, _ = http_req(f'{base}/api/video/frame.jpg')
                self.assertEqual(code, 400)
                code, _, _ = http_req(f'{base}/api/video/frame.jpg?device_id=unknown')
                self.assertEqual(code, 404)

                # /api/video/mjpg returns valid multipart JPEG stream
                with urllib.request.urlopen(f'{base}/api/video/mjpg?device_id={qdev}', timeout=5) as r:
                    self.assertIn('multipart/x-mixed-replace', r.headers.get('Content-Type', ''))
                    bnd = r.readline()
                    self.assertEqual(bnd, b'--frame\r\n')
                    ctype = r.readline()
                    self.assertEqual(ctype, b'Content-Type: image/jpeg\r\n')
                    clen_line = r.readline().decode()
                    self.assertTrue(clen_line.startswith('Content-Length: '))
                    clen = int(clen_line.split(':', 1)[1].strip())
                    self.assertEqual(r.readline(), b'\r\n')
                    mjpg_frame = r.read(clen)
                    self.assertEqual(parse_jpeg_sof0(mjpg_frame), (480, 272))

                # /api/stream (SSE) emits snapshot + packets events
                with urllib.request.urlopen(f'{base}/api/stream', timeout=5) as r:
                    self.assertIn('text/event-stream', r.headers.get('Content-Type', ''))
                    seen_events = set()
                    deadline = time.monotonic() + 3.0
                    while len(seen_events) < 2 and time.monotonic() < deadline:
                        line = r.readline().decode(errors='replace').strip()
                        if line.startswith('event: '):
                            seen_events.add(line[7:])
                    self.assertEqual(seen_events, {'snapshot', 'packets'})

                # status.json updated atomically for Hub integration
                deadline = time.monotonic() + 2.5
                us = None
                while time.monotonic() < deadline:
                    if status_path.is_file():
                        cur = json.loads(status_path.read_text())
                        if cur.get('state') == 'running' and cur.get('frames_decoded', 0) >= 1:
                            us = cur
                            break
                    time.sleep(0.1)
                self.assertIsNotNone(us, 'status.json did not reach running with decoded frames')
                self.assertEqual(us['source_mode'], 'unix')
                self.assertTrue(us['source_connected'])
                self.assertEqual(us['video_tx_devices'], 1)

                # POST /api/reset clears counters
                code, _, body = http_req(base + '/api/reset', method='POST')
                self.assertEqual(code, 200)
                self.assertTrue(json.loads(body.decode())['reset'])
                code, _, body = http_req(base + '/api/devices')
                self.assertEqual(json.loads(body.decode()), [])
            finally:
                stop_srv.set()
                proc.send_signal(signal.SIGTERM)
                rc = proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()
                ln.close()
                self.assertEqual(rc, 0)
                self.assertFalse(status_path.exists(), 'status.json should be removed on SIGTERM')

    def test_pcap_file_replay_and_web_dir(self):
        port = free_port()
        frames = build_synthetic_video_frames()
        pcap_blob = build_pcap_stream(frames, base_ts=100.0, step_s=0.0005)
        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-replay-') as td:
            pcap_path = Path(td) / 'sample.pcap'
            pcap_path.write_bytes(pcap_blob)
            web_dir = Path(td) / 'web'
            web_dir.mkdir()
            (web_dir / 'index.html').write_text('<html>CUSTOM_WEB_DIR</html>')

            proc = subprocess.Popen(
                [str(BIN),
                 '-pcap-file', str(pcap_path),
                 '-web-dir', str(web_dir),
                 '-listen', f'127.0.0.1:{port}'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                base = f'http://127.0.0.1:{port}'
                snap = None
                for _ in range(60):
                    try:
                        code, _, body = http_req(base + '/api/snapshot')
                        if code == 200:
                            data = json.loads(body.decode())
                            if data.get('devices'):
                                snap = data
                                break
                    except Exception:
                        pass
                    time.sleep(0.05)
                self.assertIsNotNone(snap)
                self.assertEqual(snap['source']['mode'], 'pcap_file')
                code, _, body = http_req(base + '/')
                self.assertEqual(code, 200)
                self.assertIn(b'CUSTOM_WEB_DIR', body)
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()

    def test_arq_harvesting_and_2pps_marker_bypass(self):
        port = free_port()

        # Build a 17-row JPEG scan, drop 2 interior packets, and send them as post-EOI ARQ within 18 ms
        row = bytes([0x28, 0xA2, 0x8A, 0x00]) * 30
        scan = bytearray([0x5a, 0x5a, 0x5a, 0x5a, 0x45, 0xba, 0x00, 0xff, 0xf0, 0xc3])
        for r in range(17):
            if r > 0:
                scan += bytes([0xFF, 0xD0 + ((r - 1) % 8)])
            scan += row
        scan += bytes([0xFF, 0xD9])

        total_pkts = (len(scan) + 30) // 31
        drops = {10, 35}
        dropped_frames = []
        base_ts = 3000.0

        def pcap_rec(ts, frame):
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            return struct.pack('<IIII', sec, usec, len(frame), len(frame)) + frame

        pcap_hdr = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147)
        cam1_blob = bytearray(pcap_hdr)
        ts = base_ts
        eoi_ts = base_ts
        for i in range(total_pkts):
            chunk = bytearray(31)
            part = scan[i * 31:(i + 1) * 31]
            chunk[:len(part)] = part
            pipe = 0xcc + (i & 3)
            hdr = bytes([
                0x01, 20, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
                0x12, 0x34, 0x20, 0x00,
                0x56, 0x95, 0xa9, 0xa9, pipe, 0x00,
            ])
            frame = hdr + bytes([1 + (i % 254)]) + bytes(chunk)
            if i in drops:
                dropped_frames.append(frame)
            else:
                cam1_blob += pcap_rec(ts, frame)
                if i == total_pkts - 1:
                    eoi_ts = ts
            ts += 0.000161

        # Post-EOI Selective ARQ retransmissions within 18 ms window
        for idx, df in enumerate(dropped_frames):
            cam1_blob += pcap_rec(eoi_ts + 0.003 + idx * 0.002, df)
        # Trailing audio marker +0.1s later to flush reorder buffer
        tail_hdr = bytes([
            0x01, 20, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
            0x12, 0x34, 0x20, 0x00, 0x56, 0x95, 0xa9, 0xa9, 0xcc, 0x00,
        ])
        cam1_blob += pcap_rec(eoi_ts + 0.1, tail_hdr + bytes([200, 0xa5, 0xa5, 0xa5, 0xa5]) + bytes(27))

        # Weak-signal camera (12:34:56:78:10) sending 6 marker-confirmed packets over ~1.8s (~3.3 pps)
        weak_frames = []
        for i in range(6):
            hdr = bytes([
                0x01, 24, 0x05, 0x11, 0x00, 0xbf, 0xa1, 0x02,
                0x12, 0x34, 0x20, 0x00,
                0x12, 0x34, 0x56, 0x78, 0x10, 0x00,
            ])
            pl = bytearray(32)
            pl[0] = i + 1
            if i in (0, 3):
                pl[1:5] = b'\x5a\x5a\x5a\x5a'
            elif i in (1, 4):
                pl[5:7] = b'\xff\xd0'
            else:
                pl[10:12] = b'\xff\xd9'
            weak_frames.append(hdr + bytes(pl))

        # Non-video 32B ShockBurst bursts (22:34:56:78:20, zero markers) over ~1.8s (~5.5 pps)
        nonvid_frames = []
        for i in range(10):
            hdr = bytes([
                0x01, 28, 0x05, 0x11, 0x00, 0xbf, 0xa1, 0x02,
                0x12, 0x34, 0x20, 0x00,
                0x22, 0x34, 0x56, 0x78, 0x20, 0x00,
            ])
            pl = bytearray(32)
            pl[0] = i + 1
            nonvid_frames.append(hdr + bytes(pl))

        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-arq-') as td:
            sock_path = Path(td) / 'esb.sock'
            stop_srv = threading.Event()
            ln = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            ln.bind(str(sock_path))
            ln.listen(4)
            ln.settimeout(0.2)

            def feed_unix():
                while not stop_srv.is_set():
                    try:
                        conn, _ = ln.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        try:
                            conn.sendall(bytes(cam1_blob))
                            # Pace weak camera (~3.3 pps) & non-video (~5.5 pps) in real time
                            t_stream = eoi_ts + 0.2
                            for step in range(10):
                                if stop_srv.is_set():
                                    break
                                conn.sendall(pcap_rec(t_stream, nonvid_frames[step]))
                                if step < len(weak_frames):
                                    conn.sendall(pcap_rec(t_stream + 0.01, weak_frames[step]))
                                t_stream += 0.20
                                time.sleep(0.18)
                            while not stop_srv.is_set():
                                time.sleep(0.05)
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
                snap = None
                for _ in range(100):
                    try:
                        code, _, body = http_req(base + '/api/snapshot')
                        if code == 200:
                            data = json.loads(body.decode())
                            devs = {d['id']: d for d in data.get('devices', [])}
                            vmap = data.get('video', {})
                            vs1 = vmap.get('56:95:a9:a9:cc/38', {})
                            if ('12:34:56:78:10/38' in devs and
                                vs1.get('arq_recovered_packets', 0) >= 2 and
                                vs1.get('arq_repaired_frames', 0) >= 1):
                                snap = data
                                break
                    except Exception:
                        pass
                    time.sleep(0.05)

                self.assertIsNotNone(snap, 'timed out waiting for ARQ repair + 2 pps weak camera')
                vs1 = snap['video']['56:95:a9:a9:cc/38']
                self.assertEqual(vs1['arq_recovered_packets'], 2)
                self.assertGreaterEqual(vs1['arq_repaired_frames'], 1)
                self.assertEqual(vs1['frames_decoded'], 1)

                devs_by_id = {d['id']: d for d in snap['devices']}
                self.assertIn('12:34:56:78:10/38', devs_by_id)
                self.assertTrue(devs_by_id['12:34:56:78:10/38']['is_video_tx'])
                # Non-video 32B ShockBurst bursts (zero markers) must NOT be promoted
                self.assertNotIn('22:34:56:78:20/38', devs_by_id)
                self.assertGreaterEqual(snap['stats']['filtered_other_devices'], 1)

                # Verify repaired JPEG snapshot is valid 480x272
                qdev = urllib.parse.quote('56:95:a9:a9:cc/38', safe='')
                code, _, jpg = http_req(f'{base}/api/video/frame.jpg?device_id={qdev}')
                self.assertEqual(code, 200)
                self.assertEqual(parse_jpeg_sof0(jpg), (480, 272))

                # SPA renders ARQ badge
                code, _, body = http_req(base + '/')
                self.assertEqual(code, 200)
                self.assertIn('ARQ +', body.decode())
            finally:
                stop_srv.set()
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()
                ln.close()

    def test_focus_relay_ssrf_and_chase3_0x40_validation(self):
        """Verify loopback-only -esb-control SSRF safety, /api/focus relay, 0x40 MCU gating, and safe SPA."""
        # 1. SSRF safety: non-loopback -esb-control must be rejected with exit code 2
        bad = subprocess.run(
            [str(BIN), '-esb-control', '8.8.8.8:57015', '-source', '127.0.0.1:1'],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(bad.returncode, 2, bad.stderr)

        # 2. Mock local w1700k-esbd /api/control on loopback
        state = {
            'focus': {
                'active': False, 'addr': '', 'prefix_bits': 40, 'mode': 'off',
                'profile': 'none', 'span_mhz': 0, 'sic_attempts': 0, 'sic_recovered': 0,
                'mmse_irc_used': 0, 'chase3_repaired': 0,
            },
        }
        calls = []

        class MockEsbHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path != '/api/control':
                    self.send_response(404)
                    self.end_headers()
                    return
                raw = json.dumps(state).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                if self.path != '/api/control':
                    self.send_response(404)
                    self.end_headers()
                    return
                n = int(self.headers.get('Content-Length', '0'))
                raw_in = self.rfile.read(n)
                try:
                    req = json.loads(raw_in.decode())
                except Exception:
                    self.send_response(400)
                    self.end_headers()
                    return
                calls.append(req)
                if req.get('focus_mode') == 'off' or req.get('focus_addr') == '':
                    state['focus'].update({'active': False, 'addr': '', 'mode': 'off'})
                elif req.get('focus_addr') == 'invalid':
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b'{"error":"invalid"}')
                    return
                else:
                    state['focus'].update({
                        'active': True,
                        'addr': req.get('focus_addr', ''),
                        'prefix_bits': req.get('focus_prefix_bits', 38),
                        'mode': req.get('focus_mode', 'auto'),
                    })
                raw = json.dumps(state).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        mock_srv = ThreadingHTTPServer(('127.0.0.1', 0), MockEsbHandler)
        mock_port = mock_srv.server_address[1]
        mock_thr = threading.Thread(target=mock_srv.serve_forever, daemon=True)
        mock_thr.start()

        # 3. Build a 2-frame PCAP:
        #    Frame 1: valid 17-row JPEG where packet #8 carries FlagRepaired (0x40 -> flags=0x73)
        #    Frame 2: same 17-row JPEG where packet #8 carries FlagRepaired (0x40 -> flags=0x73)
        #             with corrupted Huffman bytes (0xFF 0x00 / 0x00) that must be rejected cleanly
        row = bytes([0x28, 0xA2, 0x8A, 0x00]) * 30
        scan = bytearray([0x5a, 0x5a, 0x5a, 0x5a, 0x45, 0xba, 0x00, 0xff, 0xf0, 0xc3])
        for r in range(17):
            if r > 0:
                scan += bytes([0xFF, 0xD0 + ((r - 1) % 8)])
            scan += row
        scan += bytes([0xFF, 0xD9])

        def make_frame_pkts(corrupt_repaired=False):
            out = []
            total = (len(scan) + 30) // 31
            for i in range(total):
                chunk = bytearray(31)
                part = scan[i * 31:(i + 1) * 31]
                chunk[:len(part)] = part
                flags = 0x33
                if i == 8:
                    flags |= 0x40  # ESBV_FLAG_REPAIRED
                    if corrupt_repaired:
                        for j in range(12):
                            chunk[j] = 0xFF if (j % 2 == 0) else 0x00
                pipe = 0xcc + (i & 3)
                hdr = bytes([
                    0x01, 20, 0x05, flags, 0x00, 0xba, 0xa1, 0x02,
                    0x12, 0x34, 0x20, 0x00,
                    0x56, 0x95, 0xa9, 0xa9, pipe, 0x00,
                ])
                out.append(hdr + bytes([1 + (i % 254)]) + bytes(chunk))
            return out

        aud_hdr = bytes([
            0x01, 20, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02,
            0x12, 0x34, 0x20, 0x00, 0x56, 0x95, 0xa9, 0xa9, 0xcc, 0x00,
        ])
        f1 = make_frame_pkts(corrupt_repaired=False)
        f2 = make_frame_pkts(corrupt_repaired=True)
        flush_pkt = aud_hdr + bytes([200, 0xa5, 0xa5, 0xa5, 0xa5]) + bytes(27)

        def pcap_rec(ts, frame):
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            return struct.pack('<IIII', sec, usec, len(frame), len(frame)) + frame

        pcap_buf = bytearray(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147))
        for i, fr in enumerate(f1):
            pcap_buf += pcap_rec(4000.0 + i * 0.000161, fr)
        for i, fr in enumerate(f2):
            pcap_buf += pcap_rec(4000.040 + i * 0.000161, fr)
        pcap_buf += pcap_rec(4000.150, flush_pkt)
        pcap_bytes = bytes(pcap_buf)

        port = free_port()
        with tempfile.TemporaryDirectory(prefix='w1700k-esbv-focus-') as td:
            pcap_path = Path(td) / 'chase3.pcap'
            pcap_path.write_bytes(pcap_bytes)
            proc = subprocess.Popen(
                [str(BIN), '-pcap-file', str(pcap_path), '-listen', f'127.0.0.1:{port}',
                 '-esb-control', f'127.0.0.1:{mock_port}'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                base = f'http://127.0.0.1:{port}'
                snap = None
                for _ in range(80):
                    try:
                        code, _, body = http_req(base + '/api/snapshot')
                        if code == 200:
                            data = json.loads(body.decode())
                            vs = data.get('video', {}).get('56:95:a9:a9:cc/38', {})
                            if vs.get('frames_decoded', 0) >= 2:
                                snap = data
                                break
                    except Exception:
                        pass
                    time.sleep(0.05)

                self.assertIsNotNone(snap, 'timed out waiting for 2 Chase-3 test frames')
                vs = snap['video']['56:95:a9:a9:cc/38']
                self.assertGreaterEqual(vs.get('chase3_accepted', 0), 1)
                self.assertGreaterEqual(vs.get('chase3_rejected', 0), 1)

                # Verify valid 480x272 JPEG preserved despite bad Chase-3 row in frame 2
                qdev = urllib.parse.quote('56:95:a9:a9:cc/38', safe='')
                code, _, jpg = http_req(f'{base}/api/video/frame.jpg?device_id={qdev}')
                self.assertEqual(code, 200)
                self.assertEqual(parse_jpeg_sof0(jpg), (480, 272))

                # Test /api/focus GET + POST lock + POST invalid + POST unlock relay
                code, _, body = http_req(base + '/api/focus')
                self.assertEqual(code, 200)
                self.assertFalse(json.loads(body.decode())['focus']['active'])

                code, _, body = http_req(
                    base + '/api/focus', method='POST',
                    body=b'{"focus_addr":"5695a9a9cc","focus_prefix_bits":38,"focus_mode":"auto"}',
                    headers={'Content-Type': 'application/json'},
                )
                self.assertEqual(code, 200)
                res = json.loads(body.decode())
                self.assertTrue(res['focus']['active'])
                self.assertEqual(res['focus']['addr'], '5695a9a9cc')

                code, _, _ = http_req(
                    base + '/api/focus', method='POST',
                    body=b'{"focus_addr":"invalid"}',
                    headers={'Content-Type': 'application/json'},
                )
                self.assertEqual(code, 400)

                code, _, body = http_req(
                    base + '/api/focus', method='POST',
                    body=b'{"focus_addr":"","focus_mode":"off"}',
                    headers={'Content-Type': 'application/json'},
                )
                self.assertEqual(code, 200)
                self.assertFalse(json.loads(body.decode())['focus']['active'])
                self.assertEqual(len(calls), 3)

                # Verify SPA HTML markers, zero innerHTML, zero external CDNs
                code, _, html_raw = http_req(base + '/')
                self.assertEqual(code, 200)
                html = html_raw.decode()
                for marker in ('Weak-Signal Lock', './api/focus', 'Chase-3 +', 'ARQ +'):
                    self.assertIn(marker, html)
                self.assertNotIn('innerHTML', html)
                self.assertNotIn('https://', html)
                self.assertNotIn('http://', html)
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()
                mock_srv.shutdown()
                mock_srv.server_close()


if __name__ == '__main__':
    unittest.main()
