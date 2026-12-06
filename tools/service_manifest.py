#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Declarative W1700K SDR service manifest loader, generator, and validator.

Reads `services/manifest.json` as the single source of truth for on-unit
services, consumed by `build.py`, `platform/linux/sdr.py`,
`platform/rootfs/build.py`, `tools/sandbox_deploy.py`, and CI tests.

    uv run tools/service_manifest.py list [--json]
    uv run tools/service_manifest.py validate
    uv run tools/service_manifest.py radio-owners [--check | --write]
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST_PATH = ROOT / 'services' / 'manifest.json'
RADIO_OWNERS_OVERLAY = ROOT / 'platform' / 'rootfs' / 'overlay' / 'etc' / 'w1700k' / 'radio-owners.list'

ID_RE = re.compile(r'^[a-z0-9][a-z0-9-]*$')
ENV_VAR_RE = re.compile(r'^[A-Z][A-Z0-9_]*$')
TOKEN_RE = re.compile(r'^[A-Za-z0-9_./-]+$')


class ManifestError(ValueError):
    """Raised when services/manifest.json is missing, malformed, or inconsistent."""


@dataclass(frozen=True)
class ServiceSpec:
    id: str
    name: str
    description: str
    category: str
    service_dir: str
    build_target: str
    build_script: str
    binary: str
    host_artifact: str
    unit_artifact: str
    script: str
    config_file: str
    run_dir: str
    inittab_entry: str
    radio_owner: bool
    radio_env_var: str | None
    companion_of: str | None
    ports: tuple[int, ...]
    spa_port: int
    pcap_port: int
    hub_managed: bool
    boot_default: bool
    optional_flag: str | None
    opt_in: bool
    pack_preserve_config: bool

    @property
    def is_tx_optional(self) -> bool:
        return self.optional_flag == '--with-tx'

    @property
    def script_name(self) -> str:
        return Path(self.script).name

    @property
    def script_abs(self) -> str:
        return '/' + self.script.lstrip('/')

    @property
    def config_name(self) -> str:
        return Path(self.config_file).name

    def to_dict(self) -> dict[str, Any]:
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description,
            'category': self.category,
            'service_dir': self.service_dir,
            'build_target': self.build_target,
            'build_script': self.build_script,
            'binary': self.binary,
            'host_artifact': self.host_artifact,
            'unit_artifact': self.unit_artifact,
            'script': self.script,
            'config_file': self.config_file,
            'run_dir': self.run_dir,
            'inittab_entry': self.inittab_entry,
            'radio_owner': self.radio_owner,
            'radio_env_var': self.radio_env_var,
            'companion_of': self.companion_of,
            'ports': list(self.ports),
            'spa_port': self.spa_port,
            'pcap_port': self.pcap_port,
            'hub_managed': self.hub_managed,
            'boot_default': self.boot_default,
            'optional_flag': self.optional_flag,
            'opt_in': self.opt_in,
            'pack_preserve_config': self.pack_preserve_config,
        }


@dataclass(frozen=True)
class ServiceManifest:
    schema_version: int
    rootfs_hard_cap_bytes: int
    radio_extra_daemons: tuple[str, ...]
    base_overlay_scripts: tuple[str, ...]
    base_overlay_confs: tuple[str, ...]
    services: tuple[ServiceSpec, ...]

    @property
    def by_id(self) -> dict[str, ServiceSpec]:
        return {svc.id: svc for svc in self.services}

    def radio_owners(self) -> tuple[ServiceSpec, ...]:
        return tuple(svc for svc in self.services if svc.radio_owner)

    def hub_managed_services(self) -> tuple[ServiceSpec, ...]:
        return tuple(svc for svc in self.services if svc.hub_managed)

    def rx_services(self) -> tuple[ServiceSpec, ...]:
        return tuple(svc for svc in self.services if not svc.is_tx_optional)

    def tx_services(self) -> tuple[ServiceSpec, ...]:
        return tuple(svc for svc in self.services if svc.is_tx_optional)

    def build_targets(self, with_tx: bool = True) -> dict[str, tuple[str, tuple[str, ...]]]:
        """Ordered mapping of build_target -> (build_script, (unit_artifact, ...))."""
        grouped: dict[str, tuple[str, list[str]]] = {}
        for svc in self.services:
            if not with_tx and svc.is_tx_optional:
                continue
            if svc.build_target not in grouped:
                grouped[svc.build_target] = (svc.build_script, [svc.unit_artifact])
            else:
                prev_script, bins = grouped[svc.build_target]
                if prev_script != svc.build_script:
                    raise ManifestError(
                        f'build_target {svc.build_target!r} has conflicting build_script values: '
                        f'{prev_script!r} vs {svc.build_script!r}'
                    )
                if svc.unit_artifact not in bins:
                    bins.append(svc.unit_artifact)
        return {k: (script, tuple(bins)) for k, (script, bins) in grouped.items()}

    def clean_dirs(self) -> tuple[str, ...]:
        seen: list[str] = []
        for svc in self.services:
            d = f'{svc.service_dir}/build'
            if d not in seen:
                seen.append(d)
        return tuple(seen)

    def export_artifacts(self) -> tuple[tuple[str, tuple[str, ...]], ...]:
        """Pairs of (dir, (binary, ...)) for host & unit artifacts in deterministic order."""
        grouped: dict[str, list[str]] = {}
        order: list[str] = []
        for svc in self.services:
            for artifact in (svc.host_artifact, svc.unit_artifact):
                parent = Path(artifact).parent.as_posix()
                name = Path(artifact).name
                if parent not in grouped:
                    grouped[parent] = []
                    order.append(parent)
                if name not in grouped[parent]:
                    grouped[parent].append(name)
        return tuple((d, tuple(grouped[d])) for d in order)

    def unit_artifacts(self, with_tx: bool = False) -> tuple[str, ...]:
        return tuple(
            svc.unit_artifact for svc in self.services
            if with_tx or not svc.is_tx_optional
        )

    def overlay_scripts(self, with_tx: bool = False) -> tuple[str, ...]:
        names = set(self.base_overlay_scripts)
        for svc in self.services:
            if with_tx or not svc.is_tx_optional:
                names.add(svc.script_name)
        return tuple(sorted(names))

    def tx_overlay_scripts(self) -> tuple[str, ...]:
        return tuple(sorted(svc.script_name for svc in self.tx_services()))

    def overlay_confs(self, with_tx: bool = False) -> tuple[str, ...]:
        names = set(self.base_overlay_confs)
        for svc in self.services:
            if svc.pack_preserve_config:
                continue
            if with_tx or not svc.is_tx_optional:
                names.add(svc.config_name)
        return tuple(sorted(names))

    def tx_overlay_confs(self) -> tuple[str, ...]:
        return tuple(sorted(svc.config_name for svc in self.tx_services() if not svc.pack_preserve_config))

    def tx_overlay_files(self) -> set[str]:
        files: set[str] = set()
        for svc in self.tx_services():
            files.add(svc.script)
            files.add(svc.config_file)
        return files

    def tx_inittab_lines(self) -> set[str]:
        return {svc.inittab_entry for svc in self.tx_services()}

    def tx_stale_paths(self) -> tuple[str, ...]:
        paths: list[str] = []
        for svc in self.tx_services():
            paths.append(f'usr/sbin/{svc.binary}')
            paths.append(svc.script)
            paths.append(svc.config_file)
        return tuple(paths)

    def render_radio_owners(self) -> str:
        """Render the canonical /etc/w1700k/radio-owners.list table consumed by w1700k-radio-claim."""
        lines = [
            '# SPDX-License-Identifier: MIT',
            '# Generated from services/manifest.json — keep in sync (validated by tests/test_service_manifest.py).',
            '# Format: <service_id> <script_path> <daemon_name> <env_var>',
        ]
        for svc in self.radio_owners():
            if not svc.radio_env_var:
                raise ManifestError(f'radio_owner service {svc.id!r} missing radio_env_var')
            lines.append(f'{svc.id} {svc.script_abs} {svc.binary} {svc.radio_env_var}')
        return '\n'.join(lines) + '\n'


def _require_rel_path(value: Any, field: str, svc_id: str) -> str:
    if not isinstance(value, str) or not value:
        raise ManifestError(f'{svc_id}.{field}: expected non-empty string')
    if value.startswith('/') or '..' in Path(value).parts or not TOKEN_RE.fullmatch(value):
        raise ManifestError(f'{svc_id}.{field}: invalid relative path {value!r}')
    return value


def _require_str(value: Any, field: str, svc_id: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ManifestError(f'{svc_id}.{field}: expected non-empty string')
    return value


def _require_bool(value: Any, field: str, svc_id: str) -> bool:
    if not isinstance(value, bool):
        raise ManifestError(f'{svc_id}.{field}: expected boolean')
    return value


def _require_port(value: Any, field: str, svc_id: str, allow_zero: bool = True) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ManifestError(f'{svc_id}.{field}: expected integer port')
    lo = 0 if allow_zero else 1
    if not (lo <= value <= 65535):
        raise ManifestError(f'{svc_id}.{field}: port {value} out of range [{lo}, 65535]')
    return value


def load_manifest(path: Path | str = DEFAULT_MANIFEST_PATH) -> ServiceManifest:
    path = Path(path)
    try:
        raw = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise ManifestError(f'cannot load {path}: {exc}') from exc
    if not isinstance(raw, dict):
        raise ManifestError(f'{path}: top-level value must be a JSON object')
    schema_version = raw.get('schema_version')
    if schema_version != 1:
        raise ManifestError(f'{path}: unsupported schema_version {schema_version!r} (expected 1)')
    cap = raw.get('rootfs_hard_cap_bytes')
    if not isinstance(cap, int) or isinstance(cap, bool) or cap <= 0:
        raise ManifestError(f'{path}: invalid rootfs_hard_cap_bytes {cap!r}')

    def _str_tuple(key: str) -> tuple[str, ...]:
        val = raw.get(key)
        if not isinstance(val, list) or not all(isinstance(x, str) and TOKEN_RE.fullmatch(x) for x in val):
            raise ManifestError(f'{path}: {key} must be a list of safe tokens')
        return tuple(val)

    radio_extra = _str_tuple('radio_extra_daemons')
    base_scripts = _str_tuple('base_overlay_scripts')
    base_confs = _str_tuple('base_overlay_confs')

    raw_services = raw.get('services')
    if not isinstance(raw_services, list) or not raw_services:
        raise ManifestError(f'{path}: services must be a non-empty list')

    specs: list[ServiceSpec] = []
    seen_ids: set[str] = set()
    seen_bins: set[str] = set()
    seen_scripts: set[str] = set()
    seen_confs: set[str] = set()
    seen_inittab: set[str] = set()

    for idx, item in enumerate(raw_services):
        if not isinstance(item, dict):
            raise ManifestError(f'{path}: services[{idx}] must be an object')
        svc_id = item.get('id')
        if not isinstance(svc_id, str) or not ID_RE.fullmatch(svc_id):
            raise ManifestError(f'{path}: services[{idx}].id invalid: {svc_id!r}')
        if svc_id in seen_ids:
            raise ManifestError(f'{path}: duplicate service id {svc_id!r}')
        seen_ids.add(svc_id)

        name = _require_str(item.get('name'), 'name', svc_id)
        description = _require_str(item.get('description'), 'description', svc_id)
        category = _require_str(item.get('category'), 'category', svc_id)
        service_dir = _require_rel_path(item.get('service_dir'), 'service_dir', svc_id)
        build_target = _require_str(item.get('build_target'), 'build_target', svc_id)
        if not ID_RE.fullmatch(build_target):
            raise ManifestError(f'{svc_id}.build_target invalid: {build_target!r}')
        build_script = _require_rel_path(item.get('build_script'), 'build_script', svc_id)
        binary = _require_str(item.get('binary'), 'binary', svc_id)
        if not TOKEN_RE.fullmatch(binary) or '/' in binary:
            raise ManifestError(f'{svc_id}.binary invalid: {binary!r}')
        host_artifact = _require_rel_path(item.get('host_artifact'), 'host_artifact', svc_id)
        unit_artifact = _require_rel_path(item.get('unit_artifact'), 'unit_artifact', svc_id)
        script = _require_rel_path(item.get('script'), 'script', svc_id)
        config_file = _require_rel_path(item.get('config_file'), 'config_file', svc_id)
        run_dir = _require_str(item.get('run_dir'), 'run_dir', svc_id)
        if not run_dir.startswith('/run/') or '..' in Path(run_dir).parts:
            raise ManifestError(f'{svc_id}.run_dir must be under /run/: {run_dir!r}')
        inittab_entry = _require_str(item.get('inittab_entry'), 'inittab_entry', svc_id)

        radio_owner = _require_bool(item.get('radio_owner'), 'radio_owner', svc_id)
        radio_env_var = item.get('radio_env_var')
        if radio_owner:
            if not isinstance(radio_env_var, str) or not ENV_VAR_RE.fullmatch(radio_env_var):
                raise ManifestError(f'{svc_id}.radio_env_var must be uppercase env var for radio_owner')
        elif radio_env_var is not None:
            raise ManifestError(f'{svc_id}.radio_env_var must be null when radio_owner is false')

        companion_of = item.get('companion_of')
        if companion_of is not None:
            if not isinstance(companion_of, str) or not ID_RE.fullmatch(companion_of):
                raise ManifestError(f'{svc_id}.companion_of invalid: {companion_of!r}')
            if radio_owner:
                raise ManifestError(f'{svc_id}: radio_owner cannot also declare companion_of')

        raw_ports = item.get('ports')
        if not isinstance(raw_ports, list):
            raise ManifestError(f'{svc_id}.ports must be a list of ints')
        ports = tuple(_require_port(p, 'ports', svc_id, allow_zero=False) for p in raw_ports)
        spa_port = _require_port(item.get('spa_port'), 'spa_port', svc_id, allow_zero=True)
        pcap_port = _require_port(item.get('pcap_port'), 'pcap_port', svc_id, allow_zero=True)
        for p in (spa_port, pcap_port):
            if p and p not in ports:
                raise ManifestError(f'{svc_id}: port {p} not listed in ports={ports}')

        hub_managed = _require_bool(item.get('hub_managed'), 'hub_managed', svc_id)
        boot_default = _require_bool(item.get('boot_default'), 'boot_default', svc_id)
        optional_flag = item.get('optional_flag')
        if optional_flag is not None and (not isinstance(optional_flag, str) or not optional_flag.startswith('--')):
            raise ManifestError(f'{svc_id}.optional_flag must be null or --flag: {optional_flag!r}')
        opt_in = _require_bool(item.get('opt_in'), 'opt_in', svc_id)
        pack_preserve_config = _require_bool(item.get('pack_preserve_config'), 'pack_preserve_config', svc_id)

        if binary in seen_bins:
            raise ManifestError(f'duplicate binary {binary!r}')
        if script in seen_scripts:
            raise ManifestError(f'duplicate script {script!r}')
        if config_file in seen_confs:
            raise ManifestError(f'duplicate config_file {config_file!r}')
        if inittab_entry in seen_inittab:
            raise ManifestError(f'duplicate inittab_entry {inittab_entry!r}')
        seen_bins.add(binary)
        seen_scripts.add(script)
        seen_confs.add(config_file)
        seen_inittab.add(inittab_entry)

        if Path(host_artifact).name != binary or Path(unit_artifact).name != binary:
            raise ManifestError(f'{svc_id}: host_artifact/unit_artifact basename must equal binary {binary!r}')

        specs.append(ServiceSpec(
            id=svc_id,
            name=name,
            description=description,
            category=category,
            service_dir=service_dir,
            build_target=build_target,
            build_script=build_script,
            binary=binary,
            host_artifact=host_artifact,
            unit_artifact=unit_artifact,
            script=script,
            config_file=config_file,
            run_dir=run_dir,
            inittab_entry=inittab_entry,
            radio_owner=radio_owner,
            radio_env_var=radio_env_var,
            companion_of=companion_of,
            ports=ports,
            spa_port=spa_port,
            pcap_port=pcap_port,
            hub_managed=hub_managed,
            boot_default=boot_default,
            optional_flag=optional_flag,
            opt_in=opt_in,
            pack_preserve_config=pack_preserve_config,
        ))

    manifest = ServiceManifest(
        schema_version=schema_version,
        rootfs_hard_cap_bytes=cap,
        radio_extra_daemons=radio_extra,
        base_overlay_scripts=base_scripts,
        base_overlay_confs=base_confs,
        services=tuple(specs),
    )

    for svc in manifest.services:
        if svc.companion_of is not None:
            if svc.companion_of not in manifest.by_id:
                raise ManifestError(f'{svc.id}.companion_of references unknown service {svc.companion_of!r}')
            if svc.companion_of == svc.id:
                raise ManifestError(f'{svc.id}.companion_of cannot reference itself')
    return manifest


def validate_repo_paths(manifest: ServiceManifest, root: Path = ROOT) -> list[str]:
    """Return a list of drift/missing-file errors against the repository checkout."""
    errors: list[str] = []
    overlay = root / 'platform/rootfs/overlay'
    for svc in manifest.services:
        if not (root / svc.service_dir).is_dir():
            errors.append(f'{svc.id}: missing service_dir {svc.service_dir}')
        if not (root / svc.build_script).is_file():
            errors.append(f'{svc.id}: missing build_script {svc.build_script}')
        if not (overlay / svc.script).is_file():
            errors.append(f'{svc.id}: missing overlay script {svc.script}')
        if not (overlay / svc.config_file).is_file():
            errors.append(f'{svc.id}: missing overlay config_file {svc.config_file}')
    for script in manifest.base_overlay_scripts:
        if not (overlay / 'usr/sbin' / script).is_file():
            errors.append(f'base_overlay_scripts: missing usr/sbin/{script}')
    for conf in manifest.base_overlay_confs:
        if not (overlay / 'etc/w1700k' / conf).is_file():
            errors.append(f'base_overlay_confs: missing etc/w1700k/{conf}')

    owners_path = overlay / 'etc/w1700k/radio-owners.list'
    expected_owners = manifest.render_radio_owners()
    if not owners_path.is_file():
        errors.append('missing platform/rootfs/overlay/etc/w1700k/radio-owners.list')
    elif owners_path.read_text(encoding='utf-8') != expected_owners:
        errors.append('platform/rootfs/overlay/etc/w1700k/radio-owners.list is out of sync with services/manifest.json')
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--manifest', type=Path, default=DEFAULT_MANIFEST_PATH,
                        help='Path to services/manifest.json')
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_list = sub.add_parser('list', help='List declared services')
    p_list.add_argument('--json', action='store_true', dest='as_json')

    sub.add_parser('validate', help='Validate services/manifest.json against the repository')

    p_owners = sub.add_parser('radio-owners', help='Print, check, or write etc/w1700k/radio-owners.list')
    owners_mode = p_owners.add_mutually_exclusive_group()
    owners_mode.add_argument('--check', action='store_true', help='Verify overlay radio-owners.list matches manifest')
    owners_mode.add_argument('--write', action='store_true', help='Write overlay radio-owners.list from manifest')

    args = parser.parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
    except ManifestError as exc:
        print(f'service_manifest: {exc}', file=sys.stderr)
        return 1

    if args.cmd == 'list':
        if args.as_json:
            print(json.dumps([svc.to_dict() for svc in manifest.services], indent=2))
        else:
            for svc in manifest.services:
                role = 'radio-owner' if svc.radio_owner else (
                    f'companion:{svc.companion_of}' if svc.companion_of else 'independent'
                )
                opt = f' [{svc.optional_flag}]' if svc.optional_flag else ''
                print(f'{svc.id:<10} {svc.binary:<18} {role:<18} ports={list(svc.ports)}{opt}')
        return 0

    if args.cmd == 'validate':
        errors = validate_repo_paths(manifest, root=args.manifest.resolve().parents[1])
        if errors:
            for err in errors:
                print(f'ERROR: {err}', file=sys.stderr)
            return 1
        print(f'manifest OK: {len(manifest.services)} services ({len(manifest.radio_owners())} radio owners)')
        return 0

    if args.cmd == 'radio-owners':
        rendered = manifest.render_radio_owners()
        if args.write:
            RADIO_OWNERS_OVERLAY.write_text(rendered, encoding='utf-8', newline='\n')
            RADIO_OWNERS_OVERLAY.chmod(0o644)
            print(f'wrote {RADIO_OWNERS_OVERLAY.relative_to(ROOT)}')
            return 0
        if args.check:
            if not RADIO_OWNERS_OVERLAY.is_file():
                print(f'missing {RADIO_OWNERS_OVERLAY}', file=sys.stderr)
                return 1
            actual = RADIO_OWNERS_OVERLAY.read_text(encoding='utf-8')
            if actual != rendered:
                print(f'{RADIO_OWNERS_OVERLAY} is out of sync with {args.manifest}', file=sys.stderr)
                return 1
            print(f'radio-owners.list OK ({len(manifest.radio_owners())} entries)')
            return 0
        sys.stdout.write(rendered)
        return 0

    return 2


if __name__ == '__main__':
    sys.exit(main())
