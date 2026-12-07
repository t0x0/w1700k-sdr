# SPDX-License-Identifier: MIT
"""Adopt an already-installed W1700K / XR1710G unit from a second workstation over SSH.

Strictly read-only on the unit (ZERO NAND writes, ZERO /durable mounts):
  1. Verifies SSH host key (with optional --host-key-fingerprint pin) and root connectivity.
  2. Reads runtime serial from /proc/device-tree/chosen/w1700k,serial or, on stock U-Boot
     units where that property is absent, from the read-only "calibration" MTD window
     (/dev/mtdXro, first 0x800 bytes — extracting ONLY serial_number= and discarding all
     other calibration fields immediately).
  3. Captures /etc/w1700k/network.conf, /root/.ssh/authorized_keys, the unit's provisioned
     /etc/dropbear/dropbear_ed25519_host_key (when present), and running rootfs SHA-256 via
     strictly read-only `/usr/sbin/system-update status-ro`.
  4. Initializes $XDG_DATA_HOME/w1700k/units/<SERIAL>/ (known_hosts, dropbear_ed25519_host_key,
     network.conf, authorized_keys, login-key, adopted.json) so `init/flash.py --rootfs --ssh`
     works seamlessly from this workstation.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import tempfile

from . import backup, config, paperclip, provision
from .console import StepFailed
from .log import private_file

_MTD_CAL_RE = re.compile(r'^mtd(\d+):\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+"calibration"\s*$', re.M)
_SHA256_RE = re.compile(r'^[0-9a-f]{64}$')
_BOARD_RE = re.compile(r'^[A-Za-z0-9._-]{1,32}$')


@dataclass
class AdoptResult:
    serial: str
    host: str
    board: str | None
    export_address: str | None
    host_public_key: str
    host_key_fingerprint: str
    has_dropbear_host_key: bool
    running_rootfs_sha256: str | None
    has_network_conf: bool
    authorized_key_fingerprints: list[str]
    unit_dir: Path
    written_files: list[str]
    dry_run: bool


def _known_hosts_host(host: str, port: int) -> str:
    """OpenSSH known_hosts host entry (`[host]:port` when port != 22, else `host`)."""
    return f'[{host}]:{port}' if port != 22 else host


def _validate_host_port(host: str, port: int) -> None:
    if not host or host.startswith('-') or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) >= 0x7f for ch in host):
        raise StepFailed(f'invalid host: {host!r}')
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise StepFailed(f'invalid SSH port: {port!r} (expected 1..65535)')


class SshRunner:
    """Real OpenSSH transport for unit adoption (injectable for unit tests)."""

    def __init__(self, host: str, key_path: Path | None = None, known_hosts: Path | None = None,
                 port: int = 22):
        _validate_host_port(host, port)
        self.host = host
        self.key_path = Path(key_path).expanduser() if key_path else None
        self.known_hosts = Path(known_hosts).expanduser() if known_hosts else None
        self.port = int(port)
        self._pinned_kh: Path | None = None

    def scan_host_key(self) -> str:
        """Return an `ssh-ed25519 <base64>` host public key line for `self.host`."""
        kh_host = _known_hosts_host(self.host, self.port)
        if self.known_hosts and self.known_hosts.is_file():
            for line in self.known_hosts.read_text(encoding='utf-8').splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                parts = line.split()
                if len(parts) >= 3 and kh_host in parts[0].split(',') and parts[1] == 'ssh-ed25519':
                    return f'{parts[1]} {parts[2]}'
        argv = ['ssh-keyscan', '-T', '5', '-p', str(self.port), '-t', 'ed25519', '--', self.host]
        try:
            res = subprocess.run(argv, capture_output=True, text=True, timeout=15)
        except FileNotFoundError:
            raise StepFailed('ssh-keyscan is required to verify the unit SSH host key') from None
        except subprocess.TimeoutExpired:
            raise StepFailed(f'timed out scanning SSH host key from {self.host}') from None
        if res.returncode != 0:
            raise StepFailed(f'ssh-keyscan failed for {self.host}: {res.stderr.strip()}')
        for line in res.stdout.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split()
            if len(parts) >= 3 and parts[1] == 'ssh-ed25519':
                return f'{parts[1]} {parts[2]}'
        raise StepFailed(f'{self.host} did not present an ssh-ed25519 host key')

    def set_pinned_known_hosts(self, path: Path) -> None:
        self._pinned_kh = path

    def run_bytes(self, command: str, timeout: int = 30) -> tuple[int, bytes, bytes]:
        kh = self._pinned_kh or self.known_hosts
        if kh is None:
            raise StepFailed('SSH known_hosts file must be pinned before executing remote commands')
        argv = [
            'ssh',
            '-p', str(self.port),
            '-o', 'BatchMode=yes',
            '-o', 'ConnectTimeout=8',
            '-o', f'UserKnownHostsFile={kh}',
            '-o', 'StrictHostKeyChecking=yes',
        ]
        if self.key_path is not None:
            argv += ['-i', str(self.key_path), '-o', 'IdentitiesOnly=yes']
        argv += [f'root@{self.host}', command]
        try:
            res = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
            return res.returncode, res.stdout, res.stderr
        except FileNotFoundError:
            raise StepFailed('ssh client not found in PATH') from None
        except subprocess.TimeoutExpired:
            return 255, b'', b'timeout'


def _parse_export_address(network_conf: str) -> str | None:
    for line in network_conf.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('EXPORT_ADDRESS='):
            val = line.split('=', 1)[1].strip().strip('"\'').split('/', 1)[0]
            if val:
                return val
    return None


def _parse_serial_clean(text: str) -> str | None:
    cleaned = text.split('\x00', 1)[0].strip()
    if cleaned and backup.SERIAL_FORM.match(cleaned):
        return cleaned
    return None


def _parse_calibration_mtd_num(proc_mtd: str) -> str | None:
    m = _MTD_CAL_RE.search(proc_mtd)
    return m.group(1) if m else None


def _parse_running_sha256(status_ro: str) -> str | None:
    for line in status_ro.splitlines():
        if line.startswith('running='):
            val = line.split('=', 1)[1].strip().lower()
            if _SHA256_RE.match(val):
                return val
    return None


def _validate_authorized_keys(raw: bytes) -> tuple[bytes | None, list[str]]:
    if not raw or not raw.strip():
        return None, []
    valid_lines: list[bytes] = []
    fps: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(b'#'):
            continue
        try:
            _kind, body = paperclip.public_key(stripped)
        except paperclip.KeyProblem:
            continue
        valid_lines.append(stripped)
        fps.append(paperclip.fingerprint(body))
    if not valid_lines:
        return None, []
    return b'\n'.join(valid_lines) + b'\n', fps


def adopt_unit(
    host: str,
    data_dir: Path,
    key_path: Path | None = None,
    expected_serial: str | None = None,
    expected_host_fp: str | None = None,
    known_hosts: Path | None = None,
    port: int = 22,
    dry_run: bool = False,
    force: bool = False,
    runner=None,
) -> AdoptResult:
    """Inspect a running W1700K unit over read-only SSH and initialize its local unit directory."""
    _validate_host_port(host, port)
    if expected_serial is not None and not backup.SERIAL_FORM.match(expected_serial):
        raise StepFailed(f'invalid --unit serial {expected_serial!r}')

    if runner is None:
        runner = SshRunner(host, key_path=key_path, known_hosts=known_hosts, port=port)

    kh_host = _known_hosts_host(host, port)

    # 1. Verify SSH host key before running any remote command.
    host_pub = runner.scan_host_key().strip()
    parts = host_pub.split()
    if len(parts) < 2 or parts[0] != 'ssh-ed25519':
        raise StepFailed(f'unsupported host public key from {host}: {host_pub!r}')
    host_pub_norm = f'{parts[0]} {parts[1]}'
    host_fp = provision.fingerprint(host_pub_norm.encode('ascii'))
    if expected_host_fp and host_fp != expected_host_fp.strip():
        raise StepFailed(
            f'SSH host key fingerprint mismatch for {host}: '
            f'expected {expected_host_fp.strip()}, got {host_fp}'
        )

    with tempfile.TemporaryDirectory(prefix='w1700k-adopt-') as tmp:
        tmp_kh = Path(tmp) / 'known_hosts'
        tmp_kh.write_text(f'{kh_host} {host_pub_norm}\n', encoding='utf-8', newline='\n')
        if hasattr(runner, 'set_pinned_known_hosts'):
            runner.set_pinned_known_hosts(tmp_kh)

        # 2. Verify connectivity & read board + optional DT serial (strictly read-only).
        rc, out, err = runner.run_bytes(
            'cat /proc/device-tree/chosen/w1700k,board 2>/dev/null || true',
            timeout=15,
        )
        if rc == 255:
            raise StepFailed(
                f'cannot reach root@{host} over SSH ({err.decode(errors="replace").strip() or "connection failed"})'
            )
        board_raw = out.decode('ascii', errors='ignore').split('\x00', 1)[0].strip()
        board = board_raw if _BOARD_RE.match(board_raw) else None

        rc_dt, out_dt, _ = runner.run_bytes(
            'cat /proc/device-tree/chosen/w1700k,serial 2>/dev/null || true',
            timeout=15,
        )
        detected_serial = _parse_serial_clean(out_dt.decode('ascii', errors='ignore')) if rc_dt == 0 else None

        # 3. Read-only fallback: /proc/mtd -> /dev/mtdXro "calibration" 0x800-byte window (ZERO NAND writes!).
        if not detected_serial:
            rc_mtd, out_mtd, _ = runner.run_bytes('cat /proc/mtd', timeout=15)
            if rc_mtd == 0:
                mtd_num = _parse_calibration_mtd_num(out_mtd.decode('ascii', errors='ignore'))
                if mtd_num is not None:
                    rc_cal, out_cal, _ = runner.run_bytes(
                        f'dd if=/dev/mtd{mtd_num}ro bs=2048 count=1 2>/dev/null',
                        timeout=20,
                    )
                    if rc_cal == 0 and out_cal:
                        fields = backup.parse_identity(out_cal[:backup.IDENTITY_BYTES])
                        raw_ser = fields.get(backup.SERIAL_KEY, '')
                        detected_serial = _parse_serial_clean(raw_ser)

        if detected_serial and expected_serial and detected_serial != expected_serial:
            raise StepFailed(
                f'unit serial mismatch: unit reports {detected_serial!r}, '
                f'but --unit requested {expected_serial!r}'
            )
        serial = detected_serial or expected_serial
        if not serial:
            raise StepFailed(
                f'could not determine unit serial from {host} (/proc/device-tree/chosen/w1700k,serial '
                'or read-only calibration MTD); pass --unit SERIAL to override'
            )

        # 4. Read unit's /etc/w1700k/network.conf, /root/.ssh/authorized_keys, Dropbear host key,
        #    and strictly read-only `system-update status-ro` (NEVER `system-update status`!).
        rc_net, out_net, _ = runner.run_bytes('cat /etc/w1700k/network.conf 2>/dev/null || true', timeout=15)
        net_conf_text = out_net.decode('utf-8', errors='replace') if (rc_net == 0 and out_net.strip()) else None
        export_addr = _parse_export_address(net_conf_text) if net_conf_text else None

        rc_ak, out_ak, _ = runner.run_bytes('cat /root/.ssh/authorized_keys 2>/dev/null || true', timeout=15)
        auth_bytes, auth_fps = _validate_authorized_keys(out_ak if rc_ak == 0 else b'')

        rc_hk, out_hk, _ = runner.run_bytes(
            f'cat /etc/dropbear/{provision.HOST_KEY} 2>/dev/null || true',
            timeout=15,
        )
        dropbear_key: bytes | None = None
        if rc_hk == 0 and out_hk:
            try:
                derived_pub = provision.host_public_key(out_hk).decode('ascii')
            except provision.ProvisionError:
                derived_pub = None
            if derived_pub is not None:
                if derived_pub != host_pub_norm:
                    raise StepFailed(
                        f'unit Dropbear host key on disk ({provision.fingerprint(derived_pub.encode())}) '
                        f'does not match presented SSH host key ({host_fp})'
                    )
                dropbear_key = out_hk

        rc_st, out_st, _ = runner.run_bytes('/usr/sbin/system-update status-ro 2>/dev/null || true', timeout=30)
        running_sha = _parse_running_sha256(out_st.decode('ascii', errors='ignore')) if rc_st == 0 else None

    # 5. Check conflict against existing local unit directory before writing anything.
    udir = config.unit_dir(data_dir, serial)
    existing_hk = udir / provision.HOST_KEY
    existing_kh = udir / provision.KNOWN_HOSTS
    if not force:
        existing_pub: str | None = None
        if existing_hk.is_file():
            try:
                existing_pub = provision.host_public_key(existing_hk.read_bytes()).decode('ascii')
            except provision.ProvisionError:
                existing_pub = None
        elif existing_kh.is_file():
            for line in existing_kh.read_text(encoding='utf-8').splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                kparts = line.split()
                if len(kparts) >= 3 and kparts[1] == 'ssh-ed25519':
                    cand = f'{kparts[1]} {kparts[2]}'
                    if cand != host_pub_norm:
                        existing_pub = cand
                        break
        if existing_pub is not None and existing_pub != host_pub_norm:
            raise StepFailed(
                f'{udir} already exists with a different SSH host key '
                f'({provision.fingerprint(existing_pub.encode())} != {host_fp}); '
                'pass --force to replace it'
            )

    planned: list[str] = [provision.KNOWN_HOSTS, provision.LOGIN_KEY, 'adopted.json']
    if dropbear_key is not None:
        planned.insert(0, provision.HOST_KEY)
    if net_conf_text is not None:
        planned.append(provision.NETWORK)
    if auth_bytes is not None:
        planned.append('authorized_keys')

    if not dry_run:
        udir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if dropbear_key is not None:
            private_file(udir / provision.HOST_KEY, dropbear_key)
        provision.write_known_hosts(udir, host_pub_norm, (kh_host, '192.168.1.1', export_addr or '10.77.0.1'))
        if net_conf_text is not None:
            (udir / provision.NETWORK).write_text(net_conf_text, encoding='utf-8', newline='\n')
        if auth_bytes is not None:
            private_file(udir / 'authorized_keys', auth_bytes)
        login_val = auth_fps[0] if auth_fps else 'none'
        (udir / provision.LOGIN_KEY).write_text(login_val + '\n', encoding='utf-8', newline='\n')
        meta = {
            'format': 1,
            'serial': serial,
            'board': board,
            'host': host,
            'export_address': export_addr,
            'host_key_fingerprint': host_fp,
            'has_dropbear_host_key': dropbear_key is not None,
            'running_rootfs_sha256': running_sha,
            'authorized_key_fingerprints': auth_fps,
            'adopted_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        }
        (udir / 'adopted.json').write_text(json.dumps(meta, indent=2, sort_keys=True) + '\n',
                                           encoding='utf-8', newline='\n')

    return AdoptResult(
        serial=serial,
        host=host,
        board=board,
        export_address=export_addr,
        host_public_key=host_pub_norm,
        host_key_fingerprint=host_fp,
        has_dropbear_host_key=dropbear_key is not None,
        running_rootfs_sha256=running_sha,
        has_network_conf=net_conf_text is not None,
        authorized_key_fingerprints=auth_fps,
        unit_dir=udir,
        written_files=planned,
        dry_run=dry_run,
    )
