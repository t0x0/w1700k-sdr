# SPDX-License-Identifier: MIT
"""Unit tests for tools/hardware_report.py (redaction, parsing, Markdown/JSON, --from-hub)."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('hardware_report', ROOT / 'tools/hardware_report.py')
HR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HR)


SAMPLE_RAW = """<<<SECTION:dt_model>>>
W1700K SDR Unit W1700K9876ABCD
<<<SECTION:dt_compat>>>
airoha,an7581
<<<SECTION:uname>>>
Linux w1700k 6.6.11 aarch64 GNU/Linux
<<<SECTION:cmdline>>>
console=ttyS0 w1700k.board=w1700k mac=de:ad:be:ef:00:11 wifi_ssid="HomeNet" wpa_psk=SecretPass99
<<<SECTION:uptime>>>
12:00:00 up 1:05,  0 users,  load average: 0.12, 0.08, 0.05
<<<SECTION:cpuinfo>>>
processor\t: 0
processor\t: 1
processor\t: 2
processor\t: 3
<<<SECTION:meminfo>>>
MemTotal:        1984512 kB
MemFree:          512000 kB
MemAvailable:     757760 kB
<<<SECTION:mtd>>>
mtd0\tsystem\t33554432\t131072\t2048\t64\t2048\t1\t0\t4
<<<SECTION:ubi_dev>>>
ubi0\t2\t126976\t250\t40\t1\t23
<<<SECTION:ubi>>>
ubi0_0\trootfs\t60\t126976\t4911104
<<<SECTION:pci>>>
0000:01:00.0\t0x14c3\t0x7990\t0x14c3\t0x7990\t8.0 GT/s PCIe\t2\tw1700k_sdr
<<<SECTION:mdio>>>
mdio-bus:01\t0x001ccaf2\tusxgmii\trtl8261n
<<<SECTION:net>>>
eth1\tup\t5000\tfull\t9216\t2\t0\t1\t0
<<<SECTION:hwmon>>>
nct7802\ttemp1_input\t42500
nct7802\ttemp2_input\t127000
nct7802\tfan1_input\t1950
nct7802\tpwm1\t128
<<<SECTION:gps_hw>>>
gps=on
start=on
port=off
<<<SECTION:efr32_hw>>>
efr32=on
start=on
port=off
<<<SECTION:system_update>>>
running=0123456789abcdef
boot=installed
staged=
loader=applies
<<<SECTION:firmware_json>>>
{"schema": 4, "images": [{"role": "wm", "file": "wm.bin", "sha256": "abcdef0123456789abcdef0123456789"}]}
<<<SECTION:sdr_dev>>>
crw------- 1 root root 10, 120 Jan 1 00:00 /dev/w1700k-sdr
<<<SECTION:installed_bins>>>
w1700k-hubd\t220000
w1700k-sniffd\t269792
<<<SECTION:running_daemons>>>
123 root /usr/sbin/w1700k-hubd --token=tok_secret123
<<<SECTION:dmesg_hw>>>
[    1.23] spi-nand: Winbond W25N04LV was found (sn XR1710G11223344)
[    1.24] spi-nand: 512 MiB, block size: 128 KiB
[    1.25] sdr-bmt: initialized ok
[    1.26] ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterial root@box
"""


class HardwareReportTest(unittest.TestCase):
    def test_sanitize_redacts_private_patterns_and_keeps_benign(self):
        raw = (
            'board=w1700k pci=0000:01:00.0 sn1=W1700K1234ABCD sn2=xr1710g99887766 '
            'mac1=aa:bb:cc:dd:ee:ff mac2=11-22-33-44-55-66 '
            'wifi_ssid="MyHomeWifi" wpa_psk=SuperSecret99 api_key=key_abc '
            'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKey root@host'
        )
        out = HR.sanitize(raw)
        self.assertIn('board=w1700k', out)
        self.assertIn('0000:01:00.0', out)
        self.assertIn('W1700K<REDACTED>', out)
        self.assertIn('XR1710G<REDACTED>', out)
        self.assertIn('XX:XX:XX:XX:XX:XX', out)
        self.assertIn('<REDACTED_KEY>', out)
        for secret in ('1234ABCD', '99887766', 'aa:bb:cc:dd:ee:ff', '11-22-33-44-55-66',
                       'MyHomeWifi', 'SuperSecret99', 'key_abc', 'AAAAC3NzaC1'):
            self.assertNotIn(secret, out)

    def test_parse_build_and_render_markdown(self):
        sections = HR.parse_sections(SAMPLE_RAW)
        data = HR.build_report_data(sections, '10.77.0.1', redact=True)
        self.assertEqual(data['board'], 'w1700k')
        self.assertEqual(data['cpu_cores'], 4)
        self.assertEqual(data['ubi_devices'][0]['max_ec'], 23)
        self.assertEqual(data['ubi_devices'][0]['bad_pebs'], 1)
        self.assertEqual(data['mtd_partitions'][0]['bad_blocks'], 1)
        self.assertEqual(data['net_interfaces'][0]['rx_dropped'], 2)
        self.assertFalse(data['tx_installed'])

        md = HR.render_markdown(data)
        self.assertIn('# W1700K Hardware Report (`10.77.0.1`)', md)
        self.assertIn('W1700K<REDACTED>', md)
        self.assertIn('XR1710G<REDACTED>', md)
        self.assertIn('| `ubi0` | `mtd2` | 23 | 1 |', md)
        self.assertIn('| `eth1` | `up` | 5000 Mb/s | `full` | 9216 | 2/0 |', md)
        self.assertIn('42.5 °C', md)
        self.assertIn('(open/unused diode)', md)
        for secret in ('9876ABCD', '11223344', 'de:ad:be:ef:00:11', 'HomeNet',
                       'SecretPass99', 'tok_secret123', 'AAAAC3NzaC1'):
            self.assertNotIn(secret, md)
            self.assertNotIn(secret, json.dumps(data))

    def test_from_hub_http_cli_and_out(self):
        payload = {
            'schema': 1,
            'redacted': True,
            'system': {'board': 'w1700k', 'model': 'W1700K W1700K11223344', 'kernel': 'Linux 6.6.11 aarch64',
                       'uptime_s': 1234, 'ota_pending': False},
            'memory': {'total_mb': 1938, 'avail_mb': 740, 'work_total_mb': 768, 'work_free_mb': 760},
            'hwmon': [{'chip': 'nct7802', 'sensor': 'temp1_input', 'value': 41.2, 'unit': 'C'},
                      {'chip': 'nct7802', 'sensor': 'fan1_input', 'value': 1900, 'unit': 'RPM'}],
            'storage': {
                'ubi_devices': [{'dev': 'ubi0', 'mtd_num': 2, 'eb_size': 126976, 'total_ebs': 200,
                                 'avail_ebs': 40, 'bad_pebs': 0, 'max_ec': 12}],
                'ubi_volumes': [{'dev': 'ubi0_0', 'name': 'rootfs', 'reserved_ebs': 60,
                                 'usable_eb_size': 126976, 'data_bytes': 4911104, 'capacity_bytes': 7618560}],
                'mtd': [{'dev': 'mtd0', 'name': 'system', 'size': 33554432, 'erasesize': 131072,
                         'writesize': 2048, 'oobsize': 64, 'bad_blocks': 0}],
            },
            'network': [{'iface': 'eth1', 'state': 'up', 'speed_mbps': 5000, 'duplex': 'full',
                         'mtu': 9216, 'rx_dropped': 0, 'tx_dropped': 0, 'rx_errors': 0, 'tx_errors': 0}],
            'driver': {
                'device_present': True, 'module_state': 'live', 'module_refcnt': 1,
                'pci': [{'slot': '0000:01:00.0', 'vendor': '0x14c3', 'device': '0x7990',
                         'speed': '8.0 GT/s PCIe', 'width': '2', 'driver': 'w1700k_sdr'}],
                'firmware': {'schema': '4', 'summary': 'wm:abcdef012345'},
            },
            'services': [{'id': 'hub', 'daemon': 'w1700k-hubd', 'state': 'listening',
                          'running': True, 'pid': 101, 'rss_kb': 2048}],
        }

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/api/diag':
                    body = json.dumps(payload).encode('utf-8')
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, fmt, *args):
                pass

        srv = HTTPServer(('127.0.0.1', 0), Handler)
        port = srv.server_address[1]
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-hwrep-test-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        try:
            out_md = tmp / 'report.md'
            rc = HR.main(['--from-hub', '--host', '127.0.0.1', '--http-port', str(port), '--out', str(out_md)])
            self.assertEqual(rc, 0)
            md = out_md.read_text(encoding='utf-8')
            self.assertIn('W1700K<REDACTED>', md)
            self.assertNotIn('11223344', md)
            self.assertIn('41.2 °C', md)
            self.assertIn('w1700k-hubd', md)

            out_js = tmp / 'report.json'
            rc2 = HR.main(['--from-hub', '--host', '127.0.0.1', '--http-port', str(port), '--json', '--out', str(out_js)])
            self.assertEqual(rc2, 0)
            parsed = json.loads(out_js.read_text(encoding='utf-8'))
            self.assertEqual(parsed['source'], 'hub-api-diag')
            self.assertEqual(parsed['board'], 'w1700k')
        finally:
            srv.shutdown()
            srv.server_close()
            thr.join(timeout=2)


if __name__ == '__main__':
    unittest.main()
