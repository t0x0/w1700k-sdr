#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "paramiko>=3.4",
#     "ziglang>=0.13",
# ]
# ///
"""Reproducible sandbox build, SquashFS repack, and SSH OTA deploy tool for 10.77.0.1.

Eliminates ad-hoc shell one-liners and enforces hard safety checks before any image
can be staged or flashed:
  1. Always passes `-all-root` to `mksquashfs`.
  2. Verifies via `unsquashfs -ll` that 100% of SquashFS entries are `root/root`
     (preventing Dropbear SSH pubkey rejection).
  3. Verifies `root/.ssh/authorized_keys` and `etc/w1700k/network.conf` match the
     unit's provisioned backups byte-for-byte.
  4. Verifies total image size <= 7,618,560 bytes (NAND rootfs UBI volume limit).
  5. Verifies remote SHA-256 after upload, stages cleanly, reboots, and confirms.

Usage:
    uv run tools/sandbox_deploy.py build [spectrum hub ...]
    uv run tools/sandbox_deploy.py pack
    uv run tools/sandbox_deploy.py push [--ip 10.77.0.1] [--key .ssh/id_ed25519]
    uv run tools/sandbox_deploy.py all [spectrum hub ...]   # build + pack + push
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

try:
    import paramiko
except ImportError:
    paramiko = None

ROOT = Path(__file__).resolve().parents[1]
ROOTFS_LIMIT = 7_618_560
SQUASHFS_ENTRY_RE = re.compile(r'^[dlcbps-][rwxstST-]{9}\s+(\S+)\s+')
PROVISIONED_FILES = (
    ('root/.ssh/authorized_keys', 'authorized_keys', 0o600),
    ('etc/w1700k/network.conf', 'network.conf', 0o644),
)

DEFAULT_SCRATCH = Path(
    os.environ.get('W1700K_SANDBOX_SCRATCH')
    or (Path(tempfile.gettempdir()) / 'w1700k-sandbox-scratch')
)
DEFAULT_KEY = Path(
    os.environ.get('W1700K_SSH_KEY')
    or (
        ROOT / '.ssh/id_ed25519'
        if (ROOT / '.ssh/id_ed25519').is_file()
        else (ROOT.parent / '.ssh/id_ed25519' if (ROOT.parent / '.ssh/id_ed25519').is_file() else ROOT / '.ssh/id_ed25519')
    )
)

def _load_manifest_tables():
    """Load service build targets, overlay scripts/confs, and TX metadata from services/manifest.json."""
    tools_dir = ROOT / 'tools'
    manifest_path = ROOT / 'services/manifest.json'
    if manifest_path.is_file() and (tools_dir / 'service_manifest.py').is_file():
        if str(tools_dir) not in sys.path:
            sys.path.insert(0, str(tools_dir))
        import service_manifest
        m = service_manifest.load_manifest(manifest_path)
        rx_svcs = {k: (script, list(bins)) for k, (script, bins) in m.build_targets(with_tx=False).items()}
        all_svcs = {k: (script, list(bins)) for k, (script, bins) in m.build_targets(with_tx=True).items()}
        tx_svcs = {k: v for k, v in all_svcs.items() if k not in rx_svcs}
        return (
            m,
            rx_svcs,
            tx_svcs,
            m.overlay_scripts(with_tx=False),
            m.tx_overlay_scripts(),
            m.overlay_confs(with_tx=False),
            m.tx_overlay_confs(),
            m.tx_inittab_lines(),
            m.tx_stale_paths(),
        )
    rx_svcs = {
        'sniffer':   ('services/sniffer/build.py',   ['services/sniffer/build/unit/w1700k-sniffd']),
        'sigwatch':  ('services/sigwatch/build.py',  ['services/sigwatch/build/unit/w1700k-sigwatchd']),
        'gps':       ('services/gps/build.py',       ['services/gps/build/unit/w1700k-gpsd']),
        'spectrum':  ('services/spectrum/build.py',  ['services/spectrum/build/unit/w1700k-specd']),
        'radar':     ('services/radar/build.py',     ['services/radar/build/unit/w1700k-radard']),
        'elrs':      ('services/elrs/build.py',      ['services/elrs/build/unit/w1700k-elrsd']),
        'esb':       ('services/esb/build.py',       ['services/esb/build/unit/w1700k-esbd']),
        'esb-video': ('services/esb-video/build.py', ['services/esb-video/build/unit/w1700k-esb-videod']),
        'droneid':   ('services/droneid/build.py',   ['services/droneid/build/unit/w1700k-droneidd']),
        'hub':       ('services/hub/build.py',       ['services/hub/build/unit/w1700k-hubd',
                                                      'services/hub/build/unit/w1700k-sdrd']),
    }
    tx_svcs = {
        'tx':        ('services/tx/build.py',        ['services/tx/build/unit/w1700k-txd']),
    }
    ov_scripts = (
        'system-update', 'w1700k-dhcp', 'w1700k-droneid', 'w1700k-efr32', 'w1700k-elrs', 'w1700k-esb',
        'w1700k-esb-video', 'w1700k-gps', 'w1700k-gpsview', 'w1700k-hub', 'w1700k-keyslot',
        'w1700k-logcap', 'w1700k-network', 'w1700k-overrides', 'w1700k-radar', 'w1700k-radio-claim',
        'w1700k-sdr', 'w1700k-sigwatch', 'w1700k-sniffer', 'w1700k-spectrum',
    )
    tx_ov_scripts = ('w1700k-tx',)
    ov_confs = (
        'droneid.conf', 'elrs.conf', 'esb.conf', 'esb-video.conf', 'gpsview.conf',
        'hub.conf', 'led.conf', 'radar.conf', 'radio-owners.list', 'sdr.conf', 'sigwatch.conf',
        'spectrum.conf', 'thermal.conf',
    )
    tx_ov_confs = ('tx.conf',)
    tx_inittab = {'::respawn:/usr/sbin/w1700k-tx run'}
    tx_stale = ('usr/sbin/w1700k-txd', 'usr/sbin/w1700k-tx', 'etc/w1700k/tx.conf')
    return None, rx_svcs, tx_svcs, ov_scripts, tx_ov_scripts, ov_confs, tx_ov_confs, tx_inittab, tx_stale


(
    _MANIFEST,
    RX_SERVICES,
    TX_SERVICES,
    OVERLAY_SCRIPTS,
    TX_OVERLAY_SCRIPTS,
    OVERLAY_CONFS,
    TX_OVERLAY_CONFS,
    TX_INITTAB_LINES,
    TX_STALE_PATHS,
) = _load_manifest_tables()
SERVICES = {**RX_SERVICES, **TX_SERVICES}
TX_INITTAB_LINE = next(iter(sorted(TX_INITTAB_LINES)))


def _find_squashfs_tool(scratch, name):
    """Locate `mksquashfs` or `unsquashfs`: scratch/sqtools, Buildroot host/bin, then PATH."""
    candidates = [
        Path(scratch) / 'sqtools' / name,
        ROOT / 'platform/build/buildroot/host/bin' / name,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    found = shutil.which(name)
    if found:
        return Path(found)
    raise SystemExit(
        f'Missing required SquashFS tool "{name}" (checked {candidates[0]}, {candidates[1]}, and PATH); '
        'install squashfs-tools or build the Buildroot toolchain'
    )


def build_firmware(with_tx=False):
    out_dir = ROOT / 'firmware/build'
    tx_flag = '--with-tx' if with_tx else '--without-tx'
    print(f'==> Building firmware (WM/DSP/WA/patch, {tx_flag})...')
    env = os.environ.copy()
    env['W1700K_TX'] = '1' if with_tx else '0'
    subprocess.check_call(
        [sys.executable, str(ROOT / 'firmware/build.py'), '--out', str(out_dir), tx_flag],
        cwd=str(ROOT),
        env=env,
    )


def pack_firmware(unit_dir):
    fw_dir = ROOT / 'firmware/build'
    meta_path = fw_dir / 'firmware.json'
    if not meta_path.is_file():
        return
    described = json.loads(meta_path.read_text(encoding='utf-8'))
    rom = described['rom']
    dst_dir = unit_dir / 'usr/share/w1700k/firmware'
    dst_dir.mkdir(parents=True, exist_ok=True)
    lines = []
    for entry in described['containers']:
        name = entry['file']
        src = fw_dir / name
        data = src.read_bytes()
        if len(data) != entry['size'] or hashlib.sha256(data).hexdigest() != entry['sha256']:
            raise SystemExit(f'SAFETY ABORT: {src} does not match firmware.json; re-run build firmware')
        dst = dst_dir / name
        dst.write_bytes(data)
        dst.chmod(0o644)
        lines.append(' '.join([entry['role'], name, entry['sha256'], *entry.get('flags', [])]))
    manifest = (
        '# Generated from firmware.json by tools/sandbox_deploy.py; read by w1700k-sniffer load.\n'
        f'SCHEMA={described["schema"]}\n'
        f'ROM_BASE={rom["base"]:#010x}\n'
        f'ROM_SIZE={rom["size"]}\n'
        f"ROM_SHA256='{' '.join(rom['sha256'])}'\n"
        "IMAGES='" + '\n'.join(lines) + "'\n"
    )
    (dst_dir / 'manifest').write_text(manifest, encoding='utf-8', newline='\n')
    (dst_dir / 'manifest').chmod(0o644)
    shutil.copy2(meta_path, dst_dir / 'firmware.json')
    (dst_dir / 'firmware.json').chmod(0o644)


def verify_squashfs_ownership(unsq, img):
    """Gate #1: assert non-empty `unsquashfs -ll` output with 100% exact `root/root` ownership."""
    listing = subprocess.check_output(
        [str(unsq), '-ll', str(img)],
        text=True,
        encoding='utf-8',
        errors='replace',
    )
    entries = 0
    bad_own = []
    for line in listing.splitlines():
        m = SQUASHFS_ENTRY_RE.match(line)
        if not m:
            continue
        entries += 1
        if m.group(1) != 'root/root':
            bad_own.append(line)
    if entries == 0:
        raise SystemExit(f'SAFETY ABORT: {unsq} -ll returned no filesystem entries for {img}')
    if bad_own:
        raise SystemExit(f'SAFETY ABORT: non-root files in SquashFS: {bad_own[:5]}')
    return entries


def _read_squashfs_file(unsq, img, rel_path):
    """Extract one file's raw bytes from a SquashFS image using `unsquashfs`."""
    res = subprocess.run([str(unsq), '-cat', str(img), rel_path], capture_output=True)
    if res.returncode == 0:
        return res.stdout
    err = res.stderr.decode('utf-8', errors='replace')
    err_low = err.lower()
    if any(tok in err_low for tok in ('invalid option', 'unrecognized option', 'unknown option', 'syntax:')):
        with tempfile.TemporaryDirectory(prefix='w1700k-verify-') as td:
            dest = Path(td) / 'root'
            subprocess.check_call(
                [str(unsq), '-no-xattrs', '-quiet', '-no-progress', '-d', str(dest), str(img), rel_path],
                stdout=subprocess.DEVNULL,
            )
            extracted = dest / rel_path
            if not extracted.is_file():
                raise SystemExit(f'SAFETY ABORT: {rel_path} missing inside SquashFS {img}')
            return extracted.read_bytes()
    raise SystemExit(f'SAFETY ABORT: could not read {rel_path} from SquashFS {img}: {err.strip()}')


def _is_case_sensitive(directory):
    """True when `directory` resides on a case-sensitive filesystem."""
    directory = Path(directory)
    with tempfile.TemporaryDirectory(prefix='.w1700k-case-', dir=directory) as td:
        lower = Path(td) / 'probe'
        upper = Path(td) / 'PROBE'
        lower.write_bytes(b'')
        return not upper.exists()


def _require_posix_rootfs_host(directory, action):
    """Refuse Windows NTFS and case-insensitive macOS APFS for Linux rootfs unpack/pack."""
    if os.name != 'posix':
        raise SystemExit(f'SAFETY ABORT: SquashFS {action} requires POSIX (Linux/macOS or WSL/container)')
    if sys.platform == 'darwin' and not _is_case_sensitive(directory):
        raise SystemExit(
            f'SAFETY ABORT: cannot safely {action} a Linux rootfs on a case-insensitive macOS filesystem; '
            'use a case-sensitive APFS volume or Linux container'
        )


def verify_squashfs_provisioned(unsq, img, prov):
    """Gate #2: verify provisioned credentials inside the SquashFS match backups byte-for-byte."""
    prov = Path(prov)
    for rel, prov_name, _ in PROVISIONED_FILES:
        backup = prov / prov_name
        if not backup.is_file():
            raise SystemExit(f'SAFETY ABORT: missing provisioned backup {backup}')
        actual = _read_squashfs_file(unsq, img, rel)
        if actual != backup.read_bytes():
            raise SystemExit(f'SAFETY ABORT: SquashFS {rel} differs from provisioned backup {backup}')


def verify_squashfs_image(unsq, img, prov):
    """Enforce Gates #1 (100% root/root), #2 (provisioned backups match), and #3 (size limit)."""
    data = Path(img).read_bytes()
    if len(data) > ROOTFS_LIMIT:
        raise SystemExit(f'SAFETY ABORT: rootfs {len(data):,} B exceeds {ROOTFS_LIMIT:,} B limit!')
    entries = verify_squashfs_ownership(unsq, img)
    verify_squashfs_provisioned(unsq, img, prov)
    return data, hashlib.sha256(data).hexdigest(), entries


LED_BINARY = 'kernel/w1700k_sdr/build/w1700k-led'


def build_led():
    print('==> Building w1700k-led (unit clients)...')
    env = os.environ.copy()
    env['CFLAGS'] = (env.get('CFLAGS', '') + ' -Os -ffunction-sections -fdata-sections').strip()
    env['LDFLAGS'] = (env.get('LDFLAGS', '') + ' -Wl,--gc-sections -s').strip()
    subprocess.check_call(
        [sys.executable, str(ROOT / 'platform/linux/sdr.py'), 'clients'],
        cwd=str(ROOT),
        env=env,
    )
    led_bin = ROOT / LED_BINARY
    if led_bin.is_file():
        print(f'    {led_bin.name}: {led_bin.stat().st_size:,} B')


def cmd_build(names, with_tx=False):
    active = SERVICES if with_tx else RX_SERVICES
    default_targets = (
        (['firmware'] if (ROOT / 'firmware/build.py').is_file() else [])
        + (['led'] if (ROOT / 'platform/linux/sdr.py').is_file() else [])
        + [k for k in active if (ROOT / active[k][0]).is_file()]
    )
    targets = names or default_targets
    valid_choices = ['firmware', 'led', 'clients', *SERVICES]
    for name in targets:
        if name == 'firmware':
            build_firmware(with_tx=with_tx)
            continue
        if name in ('led', 'clients'):
            build_led()
            continue
        if name not in SERVICES:
            raise SystemExit(f'Unknown target "{name}". Choices: {", ".join(valid_choices)}')
        if name in TX_SERVICES and not with_tx:
            raise SystemExit('Service "tx" requires --with-tx (default builds are receive-only).')
        script, bins = SERVICES[name]
        print(f'==> Building {name} (unit)...')
        env = os.environ.copy()
        env['W1700K_TX'] = '1' if with_tx else '0'
        env['LDFLAGS'] = (env.get('LDFLAGS', '') + ' -Wl,--gc-sections -s').strip()
        subprocess.check_call([sys.executable, str(ROOT / script), 'unit'], cwd=str(ROOT), env=env)
        for b in bins:
            p = ROOT / b
            print(f'    {p.name}: {p.stat().st_size:,} B')


def cmd_bootstrap(scratch, base_rootfs):
    """Bootstrap scratch/rootfs_new_unit and provision/ backups from a known-good provisioned SquashFS."""
    scratch = Path(scratch)
    if os.name != 'posix':
        raise SystemExit('SAFETY ABORT: SquashFS bootstrap requires POSIX (Linux/macOS or WSL/container)')
    base_rootfs = Path(base_rootfs)
    if not base_rootfs.is_file():
        raise SystemExit(f'Missing base rootfs image: {base_rootfs}')
    unsq = _find_squashfs_tool(scratch, 'unsquashfs')
    verify_squashfs_ownership(unsq, base_rootfs)

    unit_dir = scratch / 'rootfs_new_unit'
    prov = scratch / 'provision'
    prov.mkdir(parents=True, exist_ok=True)
    _require_posix_rootfs_host(scratch, 'bootstrap')
    with tempfile.TemporaryDirectory(prefix='.bootstrap-', dir=scratch) as td:
        staging = Path(td) / 'rootfs_new_unit'
        subprocess.check_call(
            [str(unsq), '-no-xattrs', '-quiet', '-no-progress', '-d', str(staging), str(base_rootfs)],
            stdout=subprocess.DEVNULL,
        )
        for rel, prov_name, _ in PROVISIONED_FILES:
            src = staging / rel
            if not src.is_file():
                raise SystemExit(f'SAFETY ABORT: base rootfs is missing {rel}')
            backup = prov / prov_name
            data = src.read_bytes()
            if backup.is_file():
                if backup.read_bytes() != data:
                    raise SystemExit(f'SAFETY ABORT: base rootfs {rel} disagrees with existing backup {backup}')
            else:
                backup.write_bytes(data)
                if prov_name == 'authorized_keys':
                    backup.chmod(0o600)
        if unit_dir.exists():
            shutil.rmtree(unit_dir)
        staging.replace(unit_dir)
    print(f'BOOTSTRAP OK: {unit_dir} (from {base_rootfs})')


def cmd_pack(scratch, with_tx=False):
    if os.name != 'posix':
        raise SystemExit('SAFETY ABORT: SquashFS pack requires POSIX (Linux/macOS or WSL/container)')
    scratch = Path(scratch)
    sq = _find_squashfs_tool(scratch, 'mksquashfs')
    unsq = _find_squashfs_tool(scratch, 'unsquashfs')
    unit_dir = scratch / 'rootfs_new_unit'
    prov = scratch / 'provision'
    out = prov / 'rootfs-10.77.0.1.squashfs'

    for req in (unit_dir, prov / 'authorized_keys', prov / 'network.conf'):
        if not req.exists():
            raise SystemExit(f'Missing required sandbox asset: {req}')
    _require_posix_rootfs_host(unit_dir, 'pack')

    # Copy built radio firmware set (if firmware/build/firmware.json exists)
    pack_firmware(unit_dir)

    # Copy all built unit binaries that exist (respecting --with-tx / --without-tx)
    active = SERVICES if with_tx else RX_SERVICES
    for _, (_, bins) in active.items():
        for b in bins:
            src = ROOT / b
            if src.is_file():
                dst = unit_dir / 'usr/sbin' / src.name
                shutil.copy2(src, dst)
                dst.chmod(0o755)

    # Copy rebuilt front status LED daemon if present
    led_src = ROOT / LED_BINARY
    if led_src.is_file():
        led_dst = unit_dir / 'usr/sbin/w1700k-led'
        shutil.copy2(led_src, led_dst)
        led_dst.chmod(0o755)

    # Copy overlay scripts, configs, and inittab (never overwriting unit's network.conf / sniffer.conf / SSH keys)
    ov = ROOT / 'platform/rootfs/overlay'
    scripts = OVERLAY_SCRIPTS + (TX_OVERLAY_SCRIPTS if with_tx else ())
    confs = OVERLAY_CONFS + (TX_OVERLAY_CONFS if with_tx else ())
    for s in scripts:
        src = ov / 'usr/sbin' / s
        if src.is_file():
            dst = unit_dir / 'usr/sbin' / s
            shutil.copy2(src, dst)
            dst.chmod(0o755)
    for c in confs:
        src = ov / 'etc/w1700k' / c
        if src.is_file():
            dst = unit_dir / 'etc/w1700k' / c
            shutil.copy2(src, dst)
            dst.chmod(0o644)
    if _MANIFEST is not None:
        owners_dst = unit_dir / 'etc/w1700k/radio-owners.list'
        expected_owners = _MANIFEST.render_radio_owners()
        if owners_dst.is_file() and owners_dst.read_text(encoding='utf-8') != expected_owners:
            raise SystemExit(
                'SAFETY ABORT: overlay etc/w1700k/radio-owners.list is out of sync with services/manifest.json'
            )
        owners_dst.write_text(expected_owners, encoding='utf-8', newline='\n')
        owners_dst.chmod(0o644)
    rcs_src = ov / 'etc/init.d/rcS'
    if rcs_src.is_file():
        rcs_dst = unit_dir / 'etc/init.d/rcS'
        rcs_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(rcs_src, rcs_dst)
        rcs_dst.chmod(0o755)
    inittab_lines = (ov / 'etc/inittab').read_text(encoding='utf-8').splitlines()
    if not with_tx:
        inittab_lines = [ln for ln in inittab_lines if ln.strip() not in TX_INITTAB_LINES]
        for stale in TX_STALE_PATHS:
            (unit_dir / stale).unlink(missing_ok=True)
    (unit_dir / 'etc/inittab').write_text('\n'.join(inittab_lines) + '\n', encoding='utf-8', newline='\n')

    # Ensure provisioned unit credentials are intact in staging tree before packing
    for rel, prov_name, mode in PROVISIONED_FILES:
        if (unit_dir / rel).read_bytes() != (prov / prov_name).read_bytes():
            raise SystemExit(f'SAFETY ABORT: {rel} differs from provisioned backup {prov / prov_name}')
        (unit_dir / rel).chmod(mode)
    (unit_dir / 'root/.ssh').chmod(0o700)
    (unit_dir / 'root').chmod(0o700)

    # Pack atomically into a temp dir and replace `out` only after ALL safety gates pass
    with tempfile.TemporaryDirectory(prefix='.pack-', dir=out.parent) as td:
        tmp_out = Path(td) / out.name
        subprocess.check_call([
            str(sq), str(unit_dir), str(tmp_out),
            '-comp', 'zstd', '-b', '131072', '-all-root', '-no-xattrs', '-noappend', '-quiet',
        ])
        data, sha, entries = verify_squashfs_image(unsq, tmp_out, prov)
        tmp_out.replace(out)

    print(f'PACK OK: {out}')
    print(f'  size:   {len(data):,} / {ROOTFS_LIMIT:,} B ({100.0 * len(data) / ROOTFS_LIMIT:.1f}%, free {ROOTFS_LIMIT - len(data):,} B)')
    print(f'  sha256: {sha}')
    print(f'  owner:  100% root/root verified ({entries} entries)')
    return out, sha


def ssh_connect(ip, key_path, timeout=5):
    if paramiko is None:
        raise SystemExit('paramiko is required for SSH push (run via `uv run tools/sandbox_deploy.py`)')
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    with tempfile.TemporaryDirectory(prefix='w1700k-ssh-') as td:
        os.chmod(td, 0o700)
        tmp_key = Path(td) / 'id'
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
        fd = os.open(tmp_key, flags, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(Path(key_path).read_bytes())
        c.connect(ip, username='root', key_filename=str(tmp_key), timeout=timeout)
    return c


def ssh_run(c, cmd):
    ch = c.get_transport().open_session()
    try:
        ch.exec_command(cmd)
        return _drain_channel(ch)
    finally:
        ch.close()


def _drain_channel(ch):
    """Read stdout/stderr from a Paramiko channel until EOF before checking exit status."""
    out_chunks = []
    err_chunks = []
    while True:
        chunk = ch.recv(4096)
        if not chunk:
            break
        out_chunks.append(chunk)
        while ch.recv_stderr_ready():
            echunk = ch.recv_stderr(4096)
            if not echunk:
                break
            err_chunks.append(echunk)
    while ch.recv_stderr_ready():
        echunk = ch.recv_stderr(4096)
        if not echunk:
            break
        err_chunks.append(echunk)
    rc = ch.recv_exit_status()
    out = b''.join(out_chunks).decode('utf-8', errors='replace')
    err = b''.join(err_chunks).decode('utf-8', errors='replace')
    return rc, out, err


def cmd_push(scratch, ip, key_path, no_reboot=False):
    scratch = Path(scratch)
    prov = scratch / 'provision'
    img = prov / 'rootfs-10.77.0.1.squashfs'
    unsq = _find_squashfs_tool(scratch, 'unsquashfs')
    if not img.is_file():
        raise SystemExit(f'Missing {img}; run `pack` first')

    # Re-verify ALL local safety gates (ownership, provisioned backups, size limit) even if `push` runs standalone
    data, sha, _ = verify_squashfs_image(unsq, img, prov)

    c = ssh_connect(ip, key_path)
    try:
        rc, st, _ = ssh_run(c, 'system-update status')
        if f'running={sha}' in st and 'staged=\n' in st:
            print(f'Unit {ip} is already running and confirmed on {sha}.')
            return

        # If a previous unconfirmed update is running, confirm it before staging over it
        if 'staged=' in st:
            for line in st.splitlines():
                if line.startswith('staged=') and line != 'staged=':
                    print('Confirming currently running update before staging next...')
                    rc_c, out_c, err_c = ssh_run(c, 'system-update confirm')
                    if rc_c != 0:
                        raise SystemExit(f'confirm failed: {out_c}{err_c}')

        print(f'Uploading {len(data):,} B to {ip}:/work/system-update.squashfs ...')
        ch = c.get_transport().open_session()
        ch.exec_command('mkdir -p /work && cat > /work/system-update.squashfs && sha256sum /work/system-update.squashfs')
        mv = memoryview(data)
        for off in range(0, len(data), 65536):
            ch.sendall(mv[off:off + 65536])
        ch.shutdown_write()
        rc, out, err = _drain_channel(ch)
        ch.close()
        tokens = out.strip().split()
        remote_sha = tokens[0] if tokens else ''
        if rc != 0 or remote_sha != sha:
            raise SystemExit(f'Upload checksum mismatch (rc={rc}): expected {sha}, got {out.strip()!r} {err.strip()}')

        print('Staging with --no-rollback ...')
        rc, out, err = ssh_run(
            c,
            f'system-update stage --no-rollback /work/system-update.squashfs {sha} '
            '&& rm -f /work/system-update.squashfs',
        )
        if rc != 0:
            raise SystemExit(f'Stage failed (rc={rc}):\n{out}{err}')
        print(out.strip())

        if no_reboot:
            print('Staged (skipping reboot due to --no-reboot).')
            return

        print('Rebooting unit and waiting for SSH reconnect...')
        c.exec_command('sync && (sleep 1; reboot) >/dev/null 2>&1 </dev/null &')
    finally:
        c.close()

    time.sleep(20)
    for attempt in range(25):
        try:
            c2 = ssh_connect(ip, key_path, timeout=4)
            try:
                rc, st, _ = ssh_run(c2, 'system-update status')
                if f'running={sha}' in st:
                    rc_c, out_c, err_c = ssh_run(c2, 'system-update confirm && system-update status')
                    if rc_c != 0:
                        raise SystemExit(f'Post-reboot confirm failed: {out_c}{err_c}')
                    print(f'DEPLOYED & CONFIRMED: {ip} running {sha}')
                    return
                print(f'  waiting (attempt {attempt + 1}): running hash not yet updated')
            finally:
                c2.close()
        except Exception as e:
            print(f'  waiting for reboot (attempt {attempt + 1}): {e}')
        time.sleep(3)
    raise SystemExit('Timed out waiting for unit to come back after reboot')


def main(argv=None):
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument('--scratch', type=Path, default=argparse.SUPPRESS)
    common.add_argument('--ip', default=argparse.SUPPRESS)
    common.add_argument('--key', type=Path, default=argparse.SUPPRESS)
    tx_common = common.add_mutually_exclusive_group()
    tx_common.add_argument('--with-tx', action='store_true', default=argparse.SUPPRESS)
    tx_common.add_argument('--without-tx', action='store_true', default=argparse.SUPPRESS)

    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--scratch', type=Path, default=DEFAULT_SCRATCH)
    p.add_argument('--ip', default='10.77.0.1')
    p.add_argument('--key', type=Path, default=DEFAULT_KEY)
    tx_top = p.add_mutually_exclusive_group()
    tx_top.add_argument('--with-tx', action='store_true', default=False,
                        help='Include opt-in TX service (w1700k-txd / w1700k-tx); omitted by default')
    tx_top.add_argument('--without-tx', action='store_true', default=False,
                        help='Build strictly receive-only image (overrides W1700K_TX=1)')
    sub = p.add_subparsers(dest='cmd', required=True)

    pb = sub.add_parser('build', parents=[common], help='Cross-compile unit services')
    pb.add_argument('services', nargs='*')

    pboot = sub.add_parser('bootstrap', parents=[common],
                           help='Unpack a known-good provisioned SquashFS into scratch')
    pboot.add_argument('--base-rootfs', type=Path, required=True,
                       help='Path to a verified provisioned rootfs.squashfs')

    sub.add_parser('pack', parents=[common], help='Repack and verify -all-root SquashFS')

    pp = sub.add_parser('push', parents=[common], help='Upload, stage, reboot, and confirm over SSH')
    pp.add_argument('--no-reboot', action='store_true')

    pa = sub.add_parser('all', parents=[common], help='Build, pack, and push in one guarded flow')
    pa.add_argument('services', nargs='*')
    pa.add_argument('--no-reboot', action='store_true')

    args = p.parse_args(argv)
    if args.with_tx and args.without_tx:
        p.error('--with-tx and --without-tx are mutually exclusive')
    with_tx = True if args.with_tx else (False if args.without_tx else os.environ.get('W1700K_TX') == '1')
    if args.cmd == 'build':
        cmd_build(args.services, with_tx=with_tx)
    elif args.cmd == 'bootstrap':
        cmd_bootstrap(args.scratch, args.base_rootfs)
    elif args.cmd == 'pack':
        cmd_pack(args.scratch, with_tx=with_tx)
    elif args.cmd == 'push':
        cmd_push(args.scratch, args.ip, args.key, no_reboot=args.no_reboot)
    elif args.cmd == 'all':
        cmd_build(args.services, with_tx=with_tx)
        cmd_pack(args.scratch, with_tx=with_tx)
        cmd_push(args.scratch, args.ip, args.key, no_reboot=args.no_reboot)


if __name__ == '__main__':
    main()
