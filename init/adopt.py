#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Adopt an already-installed W1700K / XR1710G unit onto this workstation over SSH.

Allows a second workstation (that did not originally run `init/install.py` over serial) to
initialize its local per-unit directory (`$XDG_DATA_HOME/w1700k/units/<SERIAL>/`) so
`init/flash.py --rootfs --ssh` works seamlessly without touching serial or writing NAND.

    uv run init/adopt.py --host 10.77.0.1
    uv run init/adopt.py --host 10.77.0.1 --key ~/.ssh/id_ed25519 --dry-run
    uv run init/adopt.py --host 10.77.0.1 --host-key-fingerprint SHA256:... --unit SERIAL
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from initkit import adopt, config                 # noqa: E402
from initkit.console import StepFailed            # noqa: E402
from initkit.provision import ProvisionError      # noqa: E402


def main(argv: list[str] | None = None) -> int:
    settings = config.load()
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--host', default='10.77.0.1',
                        help='unit IP address or hostname reachable over SSH (default: %(default)s)')
    parser.add_argument('--port', type=int, default=22,
                        help='SSH port on the unit (default: %(default)s)')
    parser.add_argument('--key', '-i', metavar='FILE', type=Path,
                        help='SSH private key for root@HOST login (optional)')
    parser.add_argument('--unit', metavar='SERIAL',
                        help='expected unit serial (verified against unit if readable)')
    parser.add_argument('--host-key-fingerprint', metavar='SHA256:...',
                        help='strictly pin the unit SSH host key SHA-256 fingerprint')
    parser.add_argument('--known-hosts', metavar='FILE', type=Path,
                        help='existing known_hosts file containing the unit host key')
    parser.add_argument('--data-dir', type=Path, default=Path(settings['data_dir']),
                        help='where unit directories are stored (default: %(default)s)')
    parser.add_argument('--dry-run', action='store_true',
                        help='probe unit read-only over SSH and print plan without writing files')
    parser.add_argument('--force', action='store_true',
                        help='overwrite an existing unit directory even if its host key changed')
    args = parser.parse_args(argv)

    try:
        res = adopt.adopt_unit(
            host=args.host,
            data_dir=args.data_dir,
            key_path=args.key,
            expected_serial=args.unit,
            expected_host_fp=args.host_key_fingerprint,
            known_hosts=args.known_hosts,
            port=args.port,
            dry_run=args.dry_run,
            force=args.force,
        )
    except (StepFailed, ProvisionError, RuntimeError) as error:
        sys.exit(f'adopt: {error}')
    except KeyboardInterrupt:
        sys.exit('adopt: interrupted')

    verb = 'would adopt (dry-run)' if res.dry_run else 'adopted'
    print(f'adopt: {verb} unit {res.serial} at {res.host}')
    print(f'  board:       {res.board or "unknown"}')
    print(f'  host key:    {res.host_key_fingerprint}'
          + (' (Dropbear private key imported)' if res.has_dropbear_host_key else ' (known_hosts only)'))
    print(f'  rootfs sha:  {(res.running_rootfs_sha256[:16] + "...") if res.running_rootfs_sha256 else "unknown"}')
    print(f'  network:     {"copied (" + res.export_address + ")" if res.has_network_conf and res.export_address else ("copied" if res.has_network_conf else "default")}')
    print(f'  login keys:  {len(res.authorized_key_fingerprints)} key(s)')
    print(f'  unit dir:    {res.unit_dir}')
    print(f'  files:       {", ".join(res.written_files)}')
    if not res.dry_run:
        print(f'  next:        uv run init/flash.py --rootfs --ssh --device-ip {res.host} --unit {res.serial}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
