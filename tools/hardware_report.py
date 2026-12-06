#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "paramiko>=3.4",
# ]
# ///
"""Host-side read-only hardware report generator for a live W1700K / W1700K2 / XR1710G.

Runs purely from the host over SSH or HTTP (`GET /api/diag` from `w1700k-hubd`) with
zero reflashing, zero radio disruption, zero flash writes, and never mounts `/durable`.
Produces a sanitized Markdown or JSON report suitable for diagnostics or public issues.

Usage:
    uv run tools/hardware_report.py                           # SSH to root@10.77.0.1
    uv run tools/hardware_report.py --from-hub                # HTTP GET http://10.77.0.1/api/diag (no SSH)
    uv run tools/hardware_report.py --host 192.168.1.1        # query over lan3
    uv run tools/hardware_report.py --key ~/.ssh/id_ed25519   # explicit SSH private key
    uv run tools/hardware_report.py --out hw-report.md        # save Markdown report to file
    uv run tools/hardware_report.py --json                    # output structured JSON
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import urllib.error
import urllib.request

try:
    import paramiko
except ImportError:
    paramiko = None

ROOT = Path(__file__).resolve().parents[1]

# Patterns redacted by default so reports are safe to paste into public GitHub issues.
SERIAL_RE = re.compile(r'\b(W1700K|W1701K|XR1710G)[A-Z0-9]{6,}\b', re.I)
MAC_RE = re.compile(r'(?<![0-9a-fA-F:-])(?:[0-9a-fA-F]{2}([:\-])){5}[0-9a-fA-F]{2}(?![0-9a-fA-F:-])')
KEY_BLOB_RE = re.compile(r'(?:ssh-(?:ed25519|rsa)\s+|ecdsa-sha2-|-----BEGIN\s+)[^\r\n]*')
SECRET_KV_RE = re.compile(
    r'(\b(?:[a-z0-9_]*_)?(?:passphrase|private_key|wifi_pass|password|auth_key|'
    r'wpa_psk|api_key|apikey|secret|passwd|token|ssid|psk)["\']?\s*[=:]\s*)'
    r'(?:"([^"\r\n]*)"|\'([^\'\r\n]*)\'|([^\s,;&}\]]+))',
    re.I,
)

REMOTE_PROBE = r"""
emit() { printf '<<<SECTION:%s>>>\n' "$1"; }

emit dt_model
tr '\0' '\n' < /proc/device-tree/model 2>/dev/null | head -n 1 || true

emit dt_compat
tr '\0' '\n' < /proc/device-tree/compatible 2>/dev/null || true

emit uname
uname -a 2>/dev/null || true

emit cmdline
cat /proc/cmdline 2>/dev/null || true

emit uptime
uptime 2>/dev/null || true

emit cpuinfo
grep -E '^(processor|model name|Hardware|CPU part|CPU architecture|BogoMIPS)' /proc/cpuinfo 2>/dev/null || true

emit meminfo
grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached):' /proc/meminfo 2>/dev/null || true

emit mtd
for d in /sys/class/mtd/mtd[0-9]*; do
  [ -f "$d/name" ] || continue
  case "$(basename "$d")" in *ro) continue ;; esac
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$(basename "$d")" \
    "$(cat "$d/name" 2>/dev/null || echo -)" \
    "$(cat "$d/size" 2>/dev/null || echo 0)" \
    "$(cat "$d/erasesize" 2>/dev/null || echo 0)" \
    "$(cat "$d/writesize" 2>/dev/null || echo 0)" \
    "$(cat "$d/oobsize" 2>/dev/null || echo 0)" \
    "$(cat "$d/subpagesize" 2>/dev/null || echo 0)" \
    "$(cat "$d/bad_blocks" 2>/dev/null || echo -1)" \
    "$(cat "$d/ecc_failures" 2>/dev/null || echo -1)" \
    "$(cat "$d/corrected_bits" 2>/dev/null || echo -1)"
done

emit ubi_dev
for d in /sys/class/ubi/ubi[0-9]*; do
  [ -f "$d/eraseblock_size" ] || continue
  case "$(basename "$d")" in *_*) continue ;; esac
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$(basename "$d")" \
    "$(cat "$d/mtd_num" 2>/dev/null || echo -1)" \
    "$(cat "$d/eraseblock_size" 2>/dev/null || echo 0)" \
    "$(cat "$d/total_eraseblocks" 2>/dev/null || echo 0)" \
    "$(cat "$d/avail_eraseblocks" 2>/dev/null || echo 0)" \
    "$(cat "$d/bad_peb_count" 2>/dev/null || echo 0)" \
    "$(cat "$d/max_ec" 2>/dev/null || echo 0)"
done

emit ubi
for d in /sys/class/ubi/ubi[0-9]*_[0-9]*; do
  [ -f "$d/name" ] || continue
  printf '%s\t%s\t%s\t%s\t%s\n' \
    "$(basename "$d")" \
    "$(cat "$d/name" 2>/dev/null || echo -)" \
    "$(cat "$d/reserved_ebs" 2>/dev/null || echo 0)" \
    "$(cat "$d/usable_eb_size" 2>/dev/null || echo 0)" \
    "$(cat "$d/data_bytes" 2>/dev/null || echo 0)"
done

emit pci
for d in /sys/bus/pci/devices/*; do
  [ -f "$d/vendor" ] || continue
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$(basename "$d")" \
    "$(cat "$d/vendor" 2>/dev/null || echo -)" \
    "$(cat "$d/device" 2>/dev/null || echo -)" \
    "$(cat "$d/subsystem_vendor" 2>/dev/null || echo -)" \
    "$(cat "$d/subsystem_device" 2>/dev/null || echo -)" \
    "$(cat "$d/current_link_speed" 2>/dev/null || echo -)" \
    "$(cat "$d/current_link_width" 2>/dev/null || echo -)" \
    "$(basename "$(readlink "$d/driver" 2>/dev/null || echo unbound)")"
done

emit mdio
for d in /sys/bus/mdio_bus/devices/*; do
  [ -e "$d/phy_id" ] || continue
  printf '%s\t%s\t%s\t%s\n' \
    "$(basename "$d")" \
    "$(cat "$d/phy_id" 2>/dev/null || echo -)" \
    "$(cat "$d/phy_interface" 2>/dev/null || echo -)" \
    "$(basename "$(readlink "$d/driver" 2>/dev/null || echo unbound)")"
done

emit net
for d in /sys/class/net/*; do
  [ -d "$d" ] || continue
  n=$(basename "$d")
  [ "$n" = "lo" ] && continue
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$n" \
    "$(cat "$d/operstate" 2>/dev/null || echo -)" \
    "$(cat "$d/speed" 2>/dev/null || echo -)" \
    "$(cat "$d/duplex" 2>/dev/null || echo -)" \
    "$(cat "$d/mtu" 2>/dev/null || echo -)" \
    "$(cat "$d/statistics/rx_dropped" 2>/dev/null || echo 0)" \
    "$(cat "$d/statistics/tx_dropped" 2>/dev/null || echo 0)" \
    "$(cat "$d/statistics/rx_errors" 2>/dev/null || echo 0)" \
    "$(cat "$d/statistics/tx_errors" 2>/dev/null || echo 0)"
done

emit hwmon
for d in /sys/class/hwmon/hwmon*; do
  [ -f "$d/name" ] || continue
  hname=$(cat "$d/name" 2>/dev/null || echo unknown)
  for f in "$d"/temp*_input "$d"/fan*_input "$d"/pwm[0-9] "$d"/in*_input; do
    [ -r "$f" ] || continue
    printf '%s\t%s\t%s\n' "$hname" "$(basename "$f")" "$(cat "$f" 2>/dev/null || echo -)"
  done
done

emit gps_hw
if command -v w1700k-gps >/dev/null 2>&1; then
  w1700k-gps status 2>/dev/null || true
else
  echo "unavailable"
fi

emit efr32_hw
if command -v w1700k-efr32 >/dev/null 2>&1; then
  w1700k-efr32 status 2>/dev/null || true
else
  echo "unavailable"
fi

emit system_update
if command -v system-update >/dev/null 2>&1; then
  system-update status 2>/dev/null || true
else
  echo "unavailable"
fi

emit firmware_json
cat /usr/share/w1700k/firmware/firmware.json 2>/dev/null || true

emit sdr_dev
ls -l /dev/w1700k-sdr 2>/dev/null || echo "missing"

emit installed_bins
for b in /usr/sbin/w1700k-* /usr/sbin/mt7996-*; do
  [ -f "$b" ] || continue
  sz=$(wc -c < "$b" 2>/dev/null || echo 0)
  printf '%s\t%s\n' "$(basename "$b")" "$sz"
done

emit running_daemons
ps w 2>/dev/null | grep -E 'w1700k-|mt7996-|udhcpd' | grep -v grep || true

emit dmesg_hw
dmesg 2>/dev/null | grep -iE 'spi-nand|winbond|gigadevice|macronix|esmt|micron|toshiba|kioxia|bmt|rtl8261|mt7530|w1700k_sdr|an7581|nct78|mt7996' | head -n 60 || true
"""


def default_key_path():
    candidates = [
        ROOT / '.ssh/id_ed25519',
        ROOT.parent / '.ssh/id_ed25519',
        Path.home() / '.ssh/id_ed25519',
        Path.home() / '.ssh/id_ecdsa',
        Path.home() / '.ssh/id_rsa',
    ]
    for path in candidates:
        if path.is_file():
            return path
    return None


def ssh_connect(host, user, port, key_path, timeout):
    if paramiko is None:
        raise SystemExit('paramiko is required for SSH operations (run via `uv run tools/hardware_report.py`)')
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    if key_path:
        with tempfile.TemporaryDirectory(prefix='w1700k-hwrep-') as td:
            os.chmod(td, 0o700)
            tmp_key = Path(td) / 'id'
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
            fd = os.open(tmp_key, flags, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(Path(key_path).read_bytes())
            client.connect(host, port=port, username=user, key_filename=str(tmp_key), timeout=timeout)
    else:
        client.connect(host, port=port, username=user, timeout=timeout)
    return client


def _redact_secret_match(m):
    prefix = m.group(1)
    if m.group(2) is not None:
        return f'{prefix}"<REDACTED>"'
    if m.group(3) is not None:
        return f"{prefix}'<REDACTED>'"
    return f'{prefix}<REDACTED>'


def sanitize(text):
    text = KEY_BLOB_RE.sub('<REDACTED_KEY>', text)
    text = SECRET_KV_RE.sub(_redact_secret_match, text)
    text = SERIAL_RE.sub(lambda m: f'{m.group(1).upper()}<REDACTED>', text)
    text = MAC_RE.sub('XX:XX:XX:XX:XX:XX', text)
    return text


def sanitize_obj(obj):
    if isinstance(obj, str):
        return sanitize(obj)
    if isinstance(obj, list):
        return [sanitize_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: sanitize_obj(v) for k, v in obj.items()}
    return obj


def parse_sections(raw):
    sections = {}
    cur = None
    buf = []
    for line in raw.splitlines():
        if line.startswith('<<<SECTION:') and line.endswith('>>>'):
            if cur is not None:
                sections[cur] = '\n'.join(buf).strip()
            cur = line[len('<<<SECTION:'):-3]
            buf = []
        elif cur is not None:
            buf.append(line)
    if cur is not None:
        sections[cur] = '\n'.join(buf).strip()
    return sections


def parse_kv(text):
    out = {}
    for line in text.splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            out[k.strip()] = v.strip()
    return out


def human_bytes(n):
    n = int(n)
    if n >= 1024 * 1024:
        return f'{n / (1024 * 1024):.2f} MiB ({n:,} B)'
    if n >= 1024:
        return f'{n / 1024:.0f} KiB ({n:,} B)'
    return f'{n} B'


def build_report_data(sections, host, redact=True):
    def clean(s):
        return sanitize(s) if redact else s

    cmdline = clean(sections.get('cmdline', ''))
    board_m = re.search(r'\bw1700k\.board=([^\s]+)', cmdline)
    board = board_m.group(1) if board_m else 'unknown'

    cpu_cores = sum(1 for ln in sections.get('cpuinfo', '').splitlines() if ln.startswith('processor'))
    mem = {}
    for ln in sections.get('meminfo', '').splitlines():
        if ':' in ln:
            k, v = ln.split(':', 1)
            mem[k.strip()] = v.strip()

    mtd_parts = []
    for ln in sections.get('mtd', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 7:
            entry = {
                'dev': cols[0], 'name': clean(cols[1]),
                'size': int(cols[2]), 'erasesize': int(cols[3]),
                'writesize': int(cols[4]), 'oobsize': int(cols[5]),
                'subpagesize': int(cols[6]),
            }
            if len(cols) >= 10:
                entry['bad_blocks'] = int(cols[7]) if int(cols[7]) >= 0 else None
                entry['ecc_failures'] = int(cols[8]) if int(cols[8]) >= 0 else None
                entry['corrected_bits'] = int(cols[9]) if int(cols[9]) >= 0 else None
            mtd_parts.append(entry)

    ubi_devs = []
    for ln in sections.get('ubi_dev', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 7:
            ubi_devs.append({
                'dev': cols[0], 'mtd_num': int(cols[1]),
                'eb_size': int(cols[2]), 'total_ebs': int(cols[3]),
                'avail_ebs': int(cols[4]), 'bad_pebs': int(cols[5]),
                'max_ec': int(cols[6]),
            })

    ubi_vols = []
    for ln in sections.get('ubi', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 5:
            rsvd, eb, data_b = int(cols[2]), int(cols[3]), int(cols[4])
            cap = rsvd * eb
            ubi_vols.append({
                'dev': cols[0], 'name': clean(cols[1]),
                'reserved_ebs': rsvd, 'usable_eb_size': eb,
                'capacity_bytes': cap, 'data_bytes': data_b,
                'free_bytes': max(0, cap - data_b),
            })

    pci_devs = []
    for ln in sections.get('pci', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 8:
            pci_devs.append({
                'slot': cols[0], 'vendor': cols[1], 'device': cols[2],
                'subsys_vendor': cols[3], 'subsys_device': cols[4],
                'speed': cols[5], 'width': cols[6], 'driver': cols[7],
            })

    mdio_phys = []
    for ln in sections.get('mdio', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 4:
            mdio_phys.append({
                'bus_addr': cols[0], 'phy_id': cols[1],
                'interface': cols[2], 'driver': cols[3],
            })

    net_ifaces = []
    for ln in sections.get('net', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 5:
            entry = {
                'name': cols[0], 'state': cols[1],
                'speed_mbps': cols[2], 'duplex': cols[3], 'mtu': cols[4],
            }
            if len(cols) >= 9:
                entry['rx_dropped'] = int(cols[5])
                entry['tx_dropped'] = int(cols[6])
                entry['rx_errors'] = int(cols[7])
                entry['tx_errors'] = int(cols[8])
            net_ifaces.append(entry)

    sensors = []
    for ln in sections.get('hwmon', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 3:
            chip, key, val = cols[0], cols[1], cols[2]
            entry = {'chip': chip, 'sensor': key, 'raw': val}
            try:
                num = int(val)
                if key.startswith('temp'):
                    c = num / 1000.0
                    entry['formatted'] = f'{c:.1f} °C' + (' (open/unused diode)' if c >= 125.0 else '')
                elif key.startswith('fan'):
                    entry['formatted'] = f'{num} RPM'
                elif key.startswith('pwm'):
                    entry['formatted'] = f'{num}/255 ({100.0 * num / 255.0:.0f}%)'
                elif key.startswith('in'):
                    entry['formatted'] = f'{num / 1000.0:.3f} V'
                else:
                    entry['formatted'] = val
            except ValueError:
                entry['formatted'] = val
            sensors.append(entry)

    fw_info = None
    fw_raw = sections.get('firmware_json', '')
    if fw_raw:
        try:
            fw_info = json.loads(fw_raw)
        except json.JSONDecodeError:
            fw_info = None

    installed_bins = {}
    for ln in sections.get('installed_bins', '').splitlines():
        cols = ln.split('\t')
        if len(cols) >= 2:
            installed_bins[cols[0]] = int(cols[1])

    dmesg_lines = [clean(ln) for ln in sections.get('dmesg_hw', '').splitlines() if ln.strip()]
    nand_line = next((ln for ln in dmesg_lines if 'spi-nand' in ln.lower() and 'block size' in ln.lower()), '')
    nand_vendor = next((ln for ln in dmesg_lines if 'spi-nand' in ln.lower() and 'was found' in ln.lower()), '')
    bmt_line = next((ln for ln in dmesg_lines if 'sdr-bmt:' in ln.lower()), '')

    return {
        'host': host,
        'redacted': redact,
        'board': board,
        'dt_model': clean(sections.get('dt_model', '')),
        'dt_compatible': [clean(x) for x in sections.get('dt_compat', '').splitlines() if x.strip()],
        'kernel': clean(sections.get('uname', '')),
        'uptime': clean(sections.get('uptime', '')),
        'cpu_cores': cpu_cores,
        'memory': mem,
        'nand_summary': {
            'vendor_probe': nand_vendor,
            'geometry_probe': nand_line,
            'bmt': bmt_line,
            'erasesize_bytes': mtd_parts[0]['erasesize'] if mtd_parts else None,
            'writesize_bytes': mtd_parts[0]['writesize'] if mtd_parts else None,
            'oobsize_bytes': mtd_parts[0]['oobsize'] if mtd_parts else None,
        },
        'mtd_partitions': mtd_parts,
        'ubi_devices': ubi_devs,
        'ubi_volumes': ubi_vols,
        'pci_devices': pci_devs,
        'mdio_phys': mdio_phys,
        'net_interfaces': net_ifaces,
        'hwmon_sensors': sensors,
        'peripherals': {
            'gps': parse_kv(clean(sections.get('gps_hw', ''))),
            'efr32': parse_kv(clean(sections.get('efr32_hw', ''))),
        },
        'sdr_device': clean(sections.get('sdr_dev', '')),
        'firmware': sanitize_obj(fw_info) if (redact and fw_info is not None) else fw_info,
        'system_update': parse_kv(clean(sections.get('system_update', ''))),
        'installed_binaries': installed_bins,
        'tx_installed': 'w1700k-txd' in installed_bins,
        'running_daemons': [clean(ln) for ln in sections.get('running_daemons', '').splitlines() if ln.strip()],
        'dmesg_hardware': dmesg_lines,
    }


def fetch_hub_diag(host, http_port=80, timeout=10):
    url = f'http://{host}:{http_port}/api/diag' if http_port != 80 else f'http://{host}/api/diag'
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return json.loads(resp.read().decode('utf-8'))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        raise SystemExit(f'hardware_report: HTTP {url} failed: {e}') from e


def build_report_from_hub_diag(diag, host, redact=True):
    d = sanitize_obj(diag) if redact else diag
    sys_d = d.get('system') or {}
    mem_d = d.get('memory') or {}
    st_d = d.get('storage') or {}
    drv_d = d.get('driver') or {}

    mem = {}
    if mem_d.get('total_mb') is not None:
        mem['MemTotal'] = f"{mem_d['total_mb']} MiB"
    if mem_d.get('avail_mb') is not None:
        mem['MemAvailable'] = f"{mem_d['avail_mb']} MiB"
    if mem_d.get('work_free_mb') is not None:
        mem['WorkFree'] = f"{mem_d['work_free_mb']} MiB / {mem_d.get('work_total_mb', '?')} MiB"

    sensors = []
    for h in d.get('hwmon') or []:
        u = h.get('unit', '')
        val = h.get('value')
        fmt = f'{val} °C' if u == 'C' else (f'{val} RPM' if u == 'RPM' else f'{val}/255')
        sensors.append({'chip': h.get('chip', ''), 'sensor': h.get('sensor', ''), 'raw': str(val), 'formatted': fmt})

    ubi_vols = []
    for v in st_d.get('ubi_volumes') or []:
        cap = int(v.get('capacity_bytes') or 0)
        used = int(v.get('data_bytes') or 0)
        ubi_vols.append({
            'dev': v.get('dev', ''), 'name': v.get('name', ''),
            'reserved_ebs': int(v.get('reserved_ebs') or 0),
            'usable_eb_size': int(v.get('usable_eb_size') or 0),
            'capacity_bytes': cap, 'data_bytes': used, 'free_bytes': max(0, cap - used),
        })

    net_ifaces = []
    for n in d.get('network') or []:
        net_ifaces.append({
            'name': n.get('iface', ''), 'state': n.get('state', ''),
            'speed_mbps': str(n.get('speed_mbps') if n.get('speed_mbps') is not None else '-'),
            'duplex': n.get('duplex') or '-', 'mtu': str(n.get('mtu') or '-'),
            'rx_dropped': int(n.get('rx_dropped') or 0), 'tx_dropped': int(n.get('tx_dropped') or 0),
            'rx_errors': int(n.get('rx_errors') or 0), 'tx_errors': int(n.get('tx_errors') or 0),
        })

    pci_devs = [{
        'slot': p.get('slot', ''), 'vendor': p.get('vendor', ''), 'device': p.get('device', ''),
        'subsys_vendor': '-', 'subsys_device': '-',
        'speed': p.get('speed', ''), 'width': p.get('width', ''), 'driver': p.get('driver', ''),
    } for p in (drv_d.get('pci') or [])]

    svcs = d.get('services') or []
    running = [
        f"{s.get('daemon')} (id={s.get('id')}, state={s.get('state')}, pid={s.get('pid')}, rss={s.get('rss_kb')} KiB)"
        for s in svcs if s.get('running')
    ]

    return {
        'host': host,
        'source': 'hub-api-diag',
        'redacted': True if redact else bool(d.get('redacted', True)),
        'board': sys_d.get('board') or 'unknown',
        'dt_model': sys_d.get('model') or '',
        'dt_compatible': [],
        'kernel': sys_d.get('kernel') or '',
        'uptime': f"{sys_d['uptime_s']}s" if sys_d.get('uptime_s') is not None else '',
        'cpu_cores': 0,
        'memory': mem,
        'nand_summary': {
            'vendor_probe': '', 'geometry_probe': '', 'bmt': '',
            'erasesize_bytes': (st_d.get('mtd') or [{}])[0].get('erasesize'),
            'writesize_bytes': (st_d.get('mtd') or [{}])[0].get('writesize'),
            'oobsize_bytes': (st_d.get('mtd') or [{}])[0].get('oobsize'),
        },
        'mtd_partitions': st_d.get('mtd') or [],
        'ubi_devices': st_d.get('ubi_devices') or [],
        'ubi_volumes': ubi_vols,
        'pci_devices': pci_devs,
        'mdio_phys': [],
        'net_interfaces': net_ifaces,
        'hwmon_sensors': sensors,
        'peripherals': {'gps': {}, 'efr32': {}},
        'sdr_device': 'present' if drv_d.get('device_present') else 'missing',
        'driver': drv_d,
        'firmware': drv_d.get('firmware'),
        'system_update': {'ota_pending': str(bool(sys_d.get('ota_pending'))).lower()},
        'installed_binaries': {},
        'tx_installed': any(s.get('id') == 'tx' for s in svcs),
        'running_daemons': running,
        'dmesg_hardware': [],
    }


def render_markdown(r):
    lines = []
    lines.append(f'# W1700K Hardware Report (`{r["host"]}`)')
    lines.append('')
    lines.append('## System & Board')
    lines.append(f'- **Board ID:** `{r["board"]}`')
    lines.append(f'- **Device Tree Model:** `{r["dt_model"]}`')
    if r['dt_compatible']:
        lines.append(f'- **Compatible:** `{", ".join(r["dt_compatible"])}`')
    lines.append(f'- **Kernel:** `{r["kernel"]}`')
    lines.append(f'- **CPU / Memory:** {r["cpu_cores"]} cores, MemTotal `{r["memory"].get("MemTotal", "?")}`, MemAvailable `{r["memory"].get("MemAvailable", "?")}`')
    lines.append(f'- **Uptime:** `{r["uptime"]}`')
    su = r['system_update']
    if su and 'running' in su:
        lines.append(f'- **Running RootFS SHA-256:** `{su.get("running", "?")}` (boot=`{su.get("boot", "?")}`, staged=`{su.get("staged", "") or "none"}`, loader=`{su.get("loader", "?")}`)')
    lines.append(f'- **TX Build Mode:** `{"--with-tx (w1700k-txd present)" if r["tx_installed"] else "--without-tx (receive-only)"}`')
    lines.append('')

    lines.append('## NAND Flash, BMT & UBI Volumes')
    ns = r['nand_summary']
    if ns['vendor_probe']:
        lines.append(f'- **Probe:** `{ns["vendor_probe"]}`')
    if ns['geometry_probe']:
        lines.append(f'- **Geometry:** `{ns["geometry_probe"]}`')
    if ns['bmt']:
        lines.append(f'- **Vendor BMT:** `{ns["bmt"]}`')
    if r.get('ubi_devices'):
        lines.append('')
        lines.append('| UBI Device | MTD | Max EC | Bad PEBs | Avail / Total PEBs | PEB Size |')
        lines.append('| --- | ---: | ---: | ---: | ---: | ---: |')
        for u in r['ubi_devices']:
            lines.append(
                f'| `{u["dev"]}` | `mtd{u["mtd_num"]}` | {u["max_ec"]} | {u["bad_pebs"]} | '
                f'{u["avail_ebs"]} / {u["total_ebs"]} | {u["eb_size"]:,} B |'
            )
    if r['ubi_volumes']:
        lines.append('')
        lines.append('| Volume | Name | LEBs | LEB Size | Used | Capacity | Free |')
        lines.append('| --- | --- | ---: | ---: | ---: | ---: | ---: |')
        for v in r['ubi_volumes']:
            lines.append(
                f'| `{v["dev"]}` | `{v["name"]}` | {v["reserved_ebs"]} | {v["usable_eb_size"]:,} B | '
                f'{v["data_bytes"]:,} B | {v["capacity_bytes"]:,} B | {v["free_bytes"]:,} B |'
            )
    if r['mtd_partitions']:
        lines.append('')
        lines.append('| MTD | Name | Size | Erase Block | Page | OOB | Bad Blocks |')
        lines.append('| --- | --- | ---: | ---: | ---: | ---: | ---: |')
        for m in r['mtd_partitions']:
            bb = m.get('bad_blocks')
            bb_s = str(bb) if bb is not None else '-'
            lines.append(
                f'| `{m["dev"]}` | `{m["name"]}` | {human_bytes(m["size"])} | '
                f'{m["erasesize"] // 1024} KiB | {m["writesize"]} B | {m["oobsize"]} B | {bb_s} |'
            )
    lines.append('')

    lines.append('## PCIe & MT7996 SDR')
    lines.append(f'- **Device Node:** `{r["sdr_device"]}`')
    if r['pci_devices']:
        lines.append('')
        lines.append('| Slot | VID:DID | Subsys | Link | Driver |')
        lines.append('| --- | --- | --- | --- | --- |')
        for d in r['pci_devices']:
            lines.append(
                f'| `{d["slot"]}` | `{d["vendor"]}:{d["device"]}` | '
                f'`{d["subsys_vendor"]}:{d["subsys_device"]}` | {d["speed"]} x{d["width"]} | `{d["driver"]}` |'
            )
    if r['firmware'] and isinstance(r['firmware'], dict) and r['firmware'].get('images'):
        imgs = r['firmware']['images']
        lines.append('')
        lines.append(f'**Staged Firmware Bundle** (schema `{r["firmware"].get("schema", "?")}`):')
        if isinstance(imgs, list):
            for img in imgs:
                lines.append(f'- `{img.get("role")}` (`{img.get("file")}`): `{img.get("sha256", "")[:16]}…`')
        elif isinstance(imgs, dict):
            for fname, entry in sorted(imgs.items()):
                lines.append(f'- `{entry.get("role", "?")}` (`{fname}`): `{entry.get("sha256", "")[:16]}…`')
    elif r['firmware'] and isinstance(r['firmware'], dict) and r['firmware'].get('summary'):
        lines.append(f'- **Firmware Bundle** (schema `{r["firmware"].get("schema", "?")}`): `{r["firmware"]["summary"]}`')
    lines.append('')

    lines.append('## Ethernet, Switch & 10 GbE PHYs')
    if r['mdio_phys']:
        lines.append('| MDIO Address | PHY ID | Interface | Driver |')
        lines.append('| --- | --- | --- | --- |')
        for p in r['mdio_phys']:
            lines.append(f'| `{p["bus_addr"]}` | `{p["phy_id"]}` | `{p["interface"]}` | `{p["driver"]}` |')
    if r['net_interfaces']:
        lines.append('')
        lines.append('| Interface | State | Speed | Duplex | MTU | RX/TX Drops |')
        lines.append('| --- | --- | ---: | --- | ---: | ---: |')
        for n in r['net_interfaces']:
            spd = f'{n["speed_mbps"]} Mb/s' if str(n['speed_mbps']).isdigit() else n['speed_mbps']
            drops = f'{n.get("rx_dropped", 0)}/{n.get("tx_dropped", 0)}'
            lines.append(f'| `{n["name"]}` | `{n["state"]}` | {spd} | `{n["duplex"]}` | {n["mtu"]} | {drops} |')
    lines.append('')

    gps = r['peripherals']['gps']
    efr = r['peripherals']['efr32']
    if gps or efr:
        lines.append('## Onboard Peripherals (GNSS & EFR32 BLE)')
        lines.append(f'- **AG3352Q GNSS (`/dev/ttyS2`):** power=`{gps.get("gps", "?")}`, boot=`{gps.get("start", "?")}`, port=`{gps.get("port", "?")}`')
        lines.append(f'- **EFR32MG21 BLE (`/dev/ttyS1`):** reset=`{efr.get("efr32", "?")}`, boot=`{efr.get("start", "?")}`, port=`{efr.get("port", "?")}`')
        lines.append('')

    if r['hwmon_sensors']:
        lines.append('## Thermal, Fan & Voltage Sensors')
        lines.append('| Chip | Sensor | Reading |')
        lines.append('| --- | --- | --- |')
        for s in r['hwmon_sensors']:
            lines.append(f'| `{s["chip"]}` | `{s["sensor"]}` | {s["formatted"]} |')
        lines.append('')

    daemons = {k: v for k, v in sorted(r['installed_binaries'].items()) if v >= 16384 and (k.endswith('d') or k.startswith('mt7996-'))}
    if daemons:
        lines.append('## Installed Unit Daemons')
        lines.append(', '.join(f'`{k}` ({v // 1024} KiB)' for k, v in daemons.items()))
        lines.append('')

    if r['running_daemons']:
        lines.append('## Running Daemons')
        for d in r['running_daemons']:
            lines.append(f'- `{d}`')
        lines.append('')

    if r['dmesg_hardware']:
        lines.append('## Kernel Hardware Probe Excerpt (`dmesg`)')
        lines.append('```text')
        lines.extend(r['dmesg_hardware'])
        lines.append('```')
        lines.append('')

    return '\n'.join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--host', default='10.77.0.1', help='Unit IP or hostname (default: 10.77.0.1)')
    p.add_argument('--user', default='root', help='SSH username (default: root)')
    p.add_argument('--port', type=int, default=22, help='SSH port (default: 22)')
    p.add_argument('--from-hub', '--http', dest='from_hub', action='store_true',
                   help='Query Hub HTTP GET /api/diag instead of SSH (no SSH key needed)')
    p.add_argument('--http-port', type=int, default=80, help='Hub HTTP port for --from-hub (default: 80)')
    p.add_argument('--key', type=Path, default=default_key_path(),
                   help='SSH private key path (auto-detected if omitted)')
    p.add_argument('--timeout', type=int, default=10, help='Connect timeout in seconds')
    p.add_argument('--json', action='store_true', help='Output JSON instead of Markdown')
    p.add_argument('--include-private', action='store_true',
                   help='Do not redact serial numbers, MACs, or secrets (local use only)')
    p.add_argument('--out', type=Path, help='Write report to FILE instead of stdout')
    args = p.parse_args(argv)

    if args.from_hub:
        diag = fetch_hub_diag(args.host, http_port=args.http_port, timeout=args.timeout)
        data = build_report_from_hub_diag(diag, args.host, redact=not args.include_private)
    else:
        client = ssh_connect(args.host, args.user, args.port, args.key, args.timeout)
        try:
            _, stdout, stderr = client.exec_command(REMOTE_PROBE)
            raw = stdout.read().decode(errors='replace')
            err = stderr.read().decode(errors='replace').strip()
            rc = stdout.channel.recv_exit_status()
            if rc != 0 and not raw:
                sys.exit(f'hardware_report: remote probe failed ({rc}): {err}')
        finally:
            client.close()
        sections = parse_sections(raw)
        data = build_report_data(sections, args.host, redact=not args.include_private)

    output = json.dumps(data, indent=2) + '\n' if args.json else render_markdown(data)

    if args.out:
        args.out.write_text(output, encoding='utf-8', newline='\n')
        print(f'Wrote hardware report to {args.out}')
    else:
        print(output)
    return 0


if __name__ == '__main__':
    sys.exit(main())
