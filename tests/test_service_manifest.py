# SPDX-License-Identifier: MIT
"""CI validation & live mutual-exclusion tests for T0-10:
- Declarative services/manifest.json & tools/service_manifest.py
- Cross-repo sync against overlay scripts/configs, etc/inittab, radio-owners.list,
  services/hub/src/{main,config,logs}.c, build.py, platform/linux/sdr.py,
  platform/rootfs/build.py, tools/sandbox_deploy.py, and docs/services.md
- Live mock-script execution of /usr/sbin/w1700k-radio-claim proving single-radio
  mutual exclusion, input validation, missing-optional-script handling, companion
  semantics, busy detection, lock serialization, and stale-lock recovery.
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ROOT / 'platform/rootfs/overlay'
RADIO_CLAIM = OVERLAY / 'usr/sbin/w1700k-radio-claim'
RADIO_OWNERS = OVERLAY / 'etc/w1700k/radio-owners.list'
INITTAB = OVERLAY / 'etc/inittab'
HUB_MAIN = ROOT / 'services/hub/src/main.c'
HUB_CONFIG = ROOT / 'services/hub/src/config.c'
HUB_LOGS = ROOT / 'services/hub/src/logs.c'
DOCS_SERVICES = ROOT / 'docs/services.md'

sys.path.insert(0, str(ROOT / 'tools'))
import service_manifest as sm  # noqa: E402


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ServiceManifestSchemaTest(unittest.TestCase):
    def test_manifest_loads_and_validates_repo(self):
        manifest = sm.load_manifest()
        self.assertEqual(manifest.schema_version, 1)
        self.assertEqual(manifest.rootfs_hard_cap_bytes, 7_618_560)
        self.assertEqual(sm.validate_repo_paths(manifest, ROOT), [])
        self.assertEqual(len(manifest.services), 12)
        self.assertEqual(
            [s.id for s in manifest.radio_owners()],
            ['sniffer', 'elrs', 'esb', 'droneid', 'spectrum', 'radar', 'sdr', 'tx'],
        )

    def test_cli_subcommands(self):
        script = ROOT / 'tools/service_manifest.py'
        for args in (['validate'], ['list'], ['list', '--json'], ['radio-owners', '--check']):
            res = subprocess.run([sys.executable, str(script), *args], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f'{args}: {res.stderr}')
        res_json = subprocess.run([sys.executable, str(script), 'list', '--json'], capture_output=True, text=True)
        parsed = json.loads(res_json.stdout)
        self.assertEqual(len(parsed), 12)

    def test_schema_rejects_malformed_manifests(self):
        base = json.loads((ROOT / 'services/manifest.json').read_text(encoding='utf-8'))
        with tempfile.TemporaryDirectory(prefix='w1700k-manifest-bad-') as td:
            p = Path(td) / 'manifest.json'

            bad_ver = dict(base, schema_version=99)
            p.write_text(json.dumps(bad_ver), encoding='utf-8')
            with self.assertRaises(sm.ManifestError):
                sm.load_manifest(p)

            dup = dict(base, services=[base['services'][0], base['services'][0]])
            p.write_text(json.dumps(dup), encoding='utf-8')
            with self.assertRaises(sm.ManifestError):
                sm.load_manifest(p)

            bad_comp = json.loads(json.dumps(base))
            bad_comp['services'][1]['companion_of'] = 'nonexistent'
            p.write_text(json.dumps(bad_comp), encoding='utf-8')
            with self.assertRaises(sm.ManifestError):
                sm.load_manifest(p)

            bad_trav = json.loads(json.dumps(base))
            bad_trav['services'][0]['script'] = '../escape'
            p.write_text(json.dumps(bad_trav), encoding='utf-8')
            with self.assertRaises(sm.ManifestError):
                sm.load_manifest(p)

            bad_env = json.loads(json.dumps(base))
            bad_env['services'][0]['radio_env_var'] = None
            p.write_text(json.dumps(bad_env), encoding='utf-8')
            with self.assertRaises(sm.ManifestError):
                sm.load_manifest(p)


class ServiceManifestSyncTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = sm.load_manifest()
        cls.build_mod = _load_module('top_build_manifest_test', ROOT / 'build.py')
        cls.sdr_mod = _load_module('sdr_manifest_test', ROOT / 'platform/linux/sdr.py')
        cls.rootfs_mod = _load_module('rootfs_manifest_test', ROOT / 'platform/rootfs/build.py')
        cls.sd_mod = _load_module('sd_manifest_test', ROOT / 'tools/sandbox_deploy.py')

    def test_radio_owners_list_matches_manifest_byte_for_byte(self):
        self.assertTrue(RADIO_OWNERS.is_file())
        raw = RADIO_OWNERS.read_bytes()
        self.assertNotIn(b'\r', raw)
        self.assertEqual(raw.decode('utf-8'), self.manifest.render_radio_owners())
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(RADIO_OWNERS.stat().st_mode) & 0o111, 0)
            self.assertTrue(os.access(RADIO_CLAIM, os.X_OK))

    def test_overlay_scripts_and_configs_in_sync_with_manifest(self):
        service_scripts = {svc.script_name for svc in self.manifest.services}
        base_scripts = set(self.manifest.base_overlay_scripts)
        known_non_service = {'durable-close', 'durable-open', 'durable-run', 'verify-storage'}
        actual_sbin = {p.name for p in (OVERLAY / 'usr/sbin').iterdir() if p.is_file()}
        self.assertEqual(actual_sbin, service_scripts | base_scripts | known_non_service)

        service_confs = {svc.config_name for svc in self.manifest.services}
        base_confs = set(self.manifest.base_overlay_confs)
        provisioned_base_confs = {'network.conf', 'storage.conf'}
        actual_confs = {p.name for p in (OVERLAY / 'etc/w1700k').iterdir() if p.is_file()}
        self.assertEqual(actual_confs, service_confs | base_confs | provisioned_base_confs)

    def test_radio_owner_wrappers_delegate_to_radio_claim_without_copy_paste(self):
        for svc in self.manifest.services:
            script_path = OVERLAY / svc.script
            text = script_path.read_text(encoding='utf-8')
            if svc.radio_owner:
                self.assertIn('w1700k-radio-claim', text, svc.id)
                self.assertIn(f'"$RADIO_CLAIM" {svc.id}', text, svc.id)
                self.assertIn(f'"$RADIO_CLAIM" busy {svc.id}', text, svc.id)
                # Ensure no copy-pasted peer stop loop remains
                self.assertNotIn('for svc in "$SNIFFER"', text, svc.id)
                self.assertNotRegex(text, r'pidof\s+w1700k-(sniff|elrs|esb|droneid|spec|radar|sdr|tx)d\s+w1700k-', svc.id)
            else:
                self.assertNotIn('w1700k-radio-claim', text, f'non-radio service {svc.id} must not claim radio')

        # Companion stop semantics preserved
        self.assertIn('"$ESB_VIDEO" stop', (OVERLAY / 'usr/sbin/w1700k-esb').read_text(encoding='utf-8'))
        self.assertIn('"$ESB_VIDEO" stop', (OVERLAY / 'usr/sbin/w1700k-tx').read_text(encoding='utf-8'))

    def test_inittab_matches_manifest(self):
        inittab_lines = [ln.strip() for ln in INITTAB.read_text(encoding='utf-8').splitlines() if ln.strip() and not ln.strip().startswith('#')]
        manifest_inittab = [svc.inittab_entry for svc in self.manifest.services]
        for entry in manifest_inittab:
            self.assertIn(entry, inittab_lines)
        svc_respawns = [ln for ln in inittab_lines if re.fullmatch(r'::respawn:/usr/sbin/w1700k-[a-z0-9-]+ run', ln)]
        self.assertEqual(set(svc_respawns), set(manifest_inittab))

    def test_hub_c_tables_match_manifest(self):
        main_src = HUB_MAIN.read_text(encoding='utf-8')
        m_num = re.search(r'#define\s+NUM_SERVICES\s+(\d+)', main_src)
        self.assertIsNotNone(m_num)
        hub_managed = self.manifest.hub_managed_services()
        self.assertEqual(int(m_num.group(1)), len(hub_managed))

        # Parse .svcs = { [SVC_*] = { ... }, ... }
        block_m = re.search(r'\.svcs\s*=\s*\{(.*?)\n\t\t\},', main_src, re.S)
        self.assertIsNotNone(block_m, 'could not locate .svcs table in services/hub/src/main.c')
        entries = re.findall(
            r'\[(?P<enum>SVC_[A-Z0-9_]+)\]\s*=\s*\{(?P<body>.*?)\n\t\t\t\},',
            block_m.group(1),
            re.S,
        )
        self.assertEqual(len(entries), len(hub_managed))

        by_id = self.manifest.by_id
        seen_ids = set()
        enum_to_id = {}
        for enum_name, body in entries:
            sid = re.search(r'\.id\s*=\s*"([^"]+)"', body).group(1)
            daemon = re.search(r'\.daemon\s*=\s*"([^"]+)"', body).group(1)
            script = re.search(r'\.script\s*=\s*"([^"]+)"', body).group(1)
            run_dir = re.search(r'\.run_dir\s*=\s*"([^"]+)"', body).group(1)
            spa_port = int(re.search(r'\.spa_port\s*=\s*(\d+)', body).group(1))
            pcap_port = int(re.search(r'\.pcap_port\s*=\s*(\d+)', body).group(1))
            seen_ids.add(sid)
            enum_to_id[enum_name] = sid
            spec = by_id[sid]
            self.assertEqual(daemon, spec.binary, sid)
            self.assertEqual(script, spec.script_abs, sid)
            self.assertEqual(run_dir, spec.run_dir, sid)
            self.assertEqual(spa_port, spec.spa_port, sid)
            self.assertEqual(pcap_port, spec.pcap_port, sid)
        self.assertEqual(seen_ids, {s.id for s in hub_managed})

        # Verify is_radio_service_idx() exclusions match manifest radio_owner == False
        fn_m = re.search(r'static int is_radio_service_idx\(int idx\)\s*\{(.*?)\}', main_src, re.S)
        self.assertIsNotNone(fn_m)
        excluded_enums = set(re.findall(r'idx\s*!=\s*(SVC_[A-Z0-9_]+)', fn_m.group(1)))
        excluded_ids = {enum_to_id[e] for e in excluded_enums}
        expected_non_radio = {s.id for s in hub_managed if not s.radio_owner}
        self.assertEqual(excluded_ids, expected_non_radio)

        # Verify services/hub/src/config.c SERVICE_CONFIGS matches hub_managed
        cfg_src = HUB_CONFIG.read_text(encoding='utf-8')
        cfg_pairs = dict(re.findall(r'\{\s*"([a-z0-9-]+)"\s*,\s*"([a-z0-9.-]+\.conf)"\s*,', cfg_src))
        self.assertEqual(cfg_pairs, {s.id: s.config_name for s in hub_managed})

        # Verify services/hub/src/logs.c allowlist matches all manifest services
        logs_src = HUB_LOGS.read_text(encoding='utf-8')
        logs_fn = re.search(r'int logs_valid_service_id\(.*?\n\}', logs_src, re.S).group(0)
        logs_ids = set(re.findall(r'"([a-z0-9-]+)"', logs_fn))
        self.assertEqual(logs_ids, {s.id for s in self.manifest.services})

        # Verify w1700k-logcap and w1700k-overrides allowlists
        logcap_txt = (OVERLAY / 'usr/sbin/w1700k-logcap').read_text(encoding='utf-8')
        logcap_m = re.search(r'case \$SVC in\n([a-z0-9|-]+)\)', logcap_txt)
        self.assertIsNotNone(logcap_m)
        self.assertEqual(set(logcap_m.group(1).split('|')), {s.id for s in self.manifest.services})

        ovr_txt = (OVERLAY / 'usr/sbin/w1700k-overrides').read_text(encoding='utf-8')
        ovr_m = re.search(r'valid_svc\(\)\s*\{\s*case \$1 in\n\s*([a-z0-9|-]+)\)', ovr_txt)
        self.assertIsNotNone(ovr_m)
        self.assertEqual(set(ovr_m.group(1).split('|')), {s.id for s in hub_managed})

    def test_build_sdr_rootfs_and_sandbox_deploy_in_sync_with_manifest(self):
        rx_targets = self.manifest.build_targets(with_tx=False)
        all_targets = self.manifest.build_targets(with_tx=True)
        tx_targets = {k: v for k, v in all_targets.items() if k not in rx_targets}

        # build.py
        for target, (script, _) in all_targets.items():
            self.assertIn(target, self.build_mod.TARGETS)
            self.assertEqual(self.build_mod.TARGETS[target][1], [[script, 'host']])
            self.assertIn(target, self.build_mod.LINUX_ONLY)
        for clean_dir in self.manifest.clean_dirs():
            self.assertIn(clean_dir, self.build_mod.CLEAN)
            self.assertIn(clean_dir, self.build_mod.DISTCLEAN)
        for art in self.manifest.export_artifacts():
            self.assertIn(art, self.build_mod.ARTIFACTS)

        # platform/linux/sdr.py
        self.assertEqual(set(self.sdr_mod.RX_STEPS), {'module', 'clients', *rx_targets})
        self.assertEqual(set(self.sdr_mod.TX_STEPS), set(tx_targets))
        self.assertEqual(set(self.sdr_mod.STEPS), {'module', 'clients', *all_targets})

        # platform/rootfs/build.py
        self.assertEqual(
            [p.relative_to(ROOT).as_posix() for p in self.rootfs_mod.RX_SERVICE_BINARIES],
            list(self.manifest.unit_artifacts(with_tx=False)),
        )
        self.assertEqual(self.rootfs_mod.TX_OVERLAY_FILES, self.manifest.tx_overlay_files())
        self.assertEqual(self.rootfs_mod.TX_INITTAB_LINES, self.manifest.tx_inittab_lines())
        rx_overlay = self.rootfs_mod.overlay_files(with_sdr=False, with_tx=False)
        self.assertIn('usr/sbin/w1700k-radio-claim', rx_overlay)
        self.assertEqual(rx_overlay['usr/sbin/w1700k-radio-claim'][1], 0o755)
        self.assertIn('etc/w1700k/radio-owners.list', rx_overlay)
        self.assertEqual(rx_overlay['etc/w1700k/radio-owners.list'][1], 0o644)
        self.assertEqual(
            rx_overlay['etc/w1700k/radio-owners.list'][0].decode('utf-8'),
            self.manifest.render_radio_owners(),
        )

        # tools/sandbox_deploy.py
        self.assertEqual(set(self.sd_mod.RX_SERVICES), set(rx_targets))
        self.assertEqual(set(self.sd_mod.TX_SERVICES), set(tx_targets))
        self.assertIn('w1700k-radio-claim', self.sd_mod.OVERLAY_SCRIPTS)
        self.assertIn('radio-owners.list', self.sd_mod.OVERLAY_CONFS)
        self.assertNotIn('sniffer.conf', self.sd_mod.OVERLAY_CONFS)

    @unittest.skipUnless(os.name == 'posix', 'sandbox_deploy pack is POSIX-only')
    def test_sandbox_deploy_pack_stages_radio_claim_and_owners_list(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-manifest-pack-') as td:
            scratch = Path(td) / 'scratch'
            unit_dir = scratch / 'rootfs_new_unit'
            prov = scratch / 'provision'
            sq_dir = scratch / 'sqtools'
            (unit_dir / 'root/.ssh').mkdir(parents=True)
            (unit_dir / 'etc/w1700k').mkdir(parents=True)
            (unit_dir / 'usr/sbin').mkdir(parents=True)
            prov.mkdir(parents=True)
            sq_dir.mkdir(parents=True)

            auth = b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyManifestPack test@example.invalid\n'
            net = b'EXPORT_ADDRESS=10.77.0.1/24\n'
            custom_sniffer = b'SNIFFER_ENABLE=0\n# unit custom\n'
            (unit_dir / 'root/.ssh/authorized_keys').write_bytes(auth)
            (unit_dir / 'etc/w1700k/network.conf').write_bytes(net)
            (unit_dir / 'etc/w1700k/sniffer.conf').write_bytes(custom_sniffer)
            (prov / 'authorized_keys').write_bytes(auth)
            (prov / 'network.conf').write_bytes(net)
            for name in ('mksquashfs', 'unsquashfs'):
                p = sq_dir / name
                p.write_text('#!/bin/sh\n', encoding='utf-8')
                p.chmod(0o755)

            def fake_mksquashfs(cmd):
                Path(cmd[2]).write_bytes(b'hsqsFAKE')

            with mock.patch.object(self.sd_mod.subprocess, 'check_call', side_effect=fake_mksquashfs), \
                    mock.patch.object(self.sd_mod, 'verify_squashfs_image', return_value=(b'hsqsFAKE', '0' * 64, 10)):
                self.sd_mod.cmd_pack(scratch, with_tx=False)

            staged_claim = unit_dir / 'usr/sbin/w1700k-radio-claim'
            staged_owners = unit_dir / 'etc/w1700k/radio-owners.list'
            self.assertTrue(staged_claim.is_file())
            self.assertEqual(stat.S_IMODE(staged_claim.stat().st_mode), 0o755)
            self.assertEqual(staged_claim.read_bytes(), RADIO_CLAIM.read_bytes())
            self.assertTrue(staged_owners.is_file())
            self.assertEqual(stat.S_IMODE(staged_owners.stat().st_mode), 0o644)
            self.assertEqual(staged_owners.read_text(encoding='utf-8'), self.manifest.render_radio_owners())
            # Preserved unit configs must not be overwritten
            self.assertEqual((unit_dir / 'etc/w1700k/sniffer.conf').read_bytes(), custom_sniffer)
            self.assertEqual((unit_dir / 'etc/w1700k/network.conf').read_bytes(), net)

    def test_docs_services_table_matches_manifest(self):
        doc = DOCS_SERVICES.read_text(encoding='utf-8')
        lines = doc.splitlines()
        start = next(
            i for i, ln in enumerate(lines)
            if ln.startswith('| Service | Directory | Binary |')
        )
        table_lines = []
        for ln in lines[start + 2:]:
            if not ln.startswith('|'):
                break
            table_lines.append(ln)
        self.assertEqual(len(table_lines), len(self.manifest.services))
        by_bin = {svc.binary: svc for svc in self.manifest.services}
        seen_bins = set()
        for row in table_lines:
            cols = [c.strip() for c in row.strip('|').split('|')]
            self.assertGreaterEqual(len(cols), 6, row)
            dir_col, bin_col, cli_col, port_col = cols[1], cols[2], cols[3], cols[4]
            bin_name = bin_col.strip('`')
            self.assertIn(bin_name, by_bin, row)
            seen_bins.add(bin_name)
            svc = by_bin[bin_name]
            self.assertIn(svc.service_dir + '/', dir_col, svc.id)
            self.assertIn(f'`{svc.script_name}`', cli_col, svc.id)
            self.assertIn(f'`{svc.config_name}`', cli_col, svc.id)
            for port in svc.ports:
                self.assertIn(str(port), port_col, f'{svc.id} missing port {port} in docs/services.md')
        self.assertEqual(seen_bins, set(by_bin))

    @unittest.skipUnless(os.name == 'posix' and shutil.which('sh'), 'needs POSIX sh')
    def test_all_overlay_shell_scripts_pass_sh_n(self):
        shells = [['sh', '-n']]
        if shutil.which('busybox'):
            shells.append(['busybox', 'sh', '-n'])
        scripts = sorted([*(OVERLAY / 'etc/init.d').iterdir(), *(OVERLAY / 'usr/sbin').iterdir()])
        self.assertGreater(len(scripts), 15)
        for script in scripts:
            if not script.is_file():
                continue
            for shell_cmd in shells:
                res = subprocess.run([*shell_cmd, str(script)], capture_output=True, text=True)
                self.assertEqual((res.returncode, res.stderr), (0, ''), f'{shell_cmd} {script.name}')


@unittest.skipUnless(os.name == 'posix' and shutil.which('sh'), 'needs POSIX sh')
class RadioClaimLiveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-radio-claim-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.manifest = sm.load_manifest()
        self.owners = self.manifest.radio_owners()
        self.log = self.tmp / 'stops.log'
        self.log.write_text('', encoding='utf-8')
        self.lock_dir = self.tmp / 'claim.lock'
        self.stubs: dict[str, Path] = {}
        self.owners_file = self.tmp / 'radio-owners.list'
        lines = ['# mock radio-owners.list for unit tests']
        for svc in self.owners:
            stub = self.tmp / f'mock-{svc.script_name}'
            stub.write_text(
                f'#!/bin/sh\necho "{svc.id}:$*" >> "{self.log}"\nexit 0\n',
                encoding='utf-8',
            )
            stub.chmod(0o755)
            self.stubs[svc.id] = stub
            lines.append(f'{svc.id} {stub} {svc.binary} {svc.radio_env_var}')
        self.owners_file.write_text('\n'.join(lines) + '\n', encoding='utf-8')

    def _run_claim(self, *args, env_extra=None):
        env = dict(
            os.environ,
            W1700K_RADIO_OWNERS=str(self.owners_file),
            W1700K_RADIO_CLAIM_LOCK=str(self.lock_dir),
            W1700K_STATE=str(self.tmp / 'state.json'),
        )
        # Clear any stray W1700K_* owner env vars from parent environment
        for svc in self.owners:
            if svc.radio_env_var:
                env.pop(svc.radio_env_var, None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(['sh', str(RADIO_CLAIM), *args], capture_output=True, text=True, env=env, timeout=15)

    def test_claim_esb_stops_all_other_radio_owners_without_stopping_esb(self):
        res = self._run_claim('esb')
        self.assertEqual(res.returncode, 0, res.stderr)
        expected = [f'{svc.id}:stop' for svc in self.owners if svc.id != 'esb']
        self.assertEqual(self.log.read_text(encoding='utf-8').splitlines(), expected)
        self.assertNotIn('esb:stop', self.log.read_text(encoding='utf-8'))
        self.assertFalse(self.lock_dir.exists())

    def test_claim_every_radio_owner_individually(self):
        for target in self.owners:
            for argv in ((target.id,), ('claim', target.id)):
                self.log.write_text('', encoding='utf-8')
                res = self._run_claim(*argv)
                self.assertEqual(res.returncode, 0, f'{argv}: {res.stderr}')
                expected = [f'{svc.id}:stop' for svc in self.owners if svc.id != target.id]
                self.assertEqual(self.log.read_text(encoding='utf-8').splitlines(), expected, argv)

    def test_missing_optional_tx_script_is_skipped_cleanly(self):
        self.stubs['tx'].unlink()
        res = self._run_claim('esb')
        self.assertEqual(res.returncode, 0, res.stderr)
        expected = [f'{svc.id}:stop' for svc in self.owners if svc.id not in ('esb', 'tx')]
        self.assertEqual(self.log.read_text(encoding='utf-8').splitlines(), expected)

    def test_env_override_replaces_script_path_safely(self):
        alt = self.tmp / 'alt-sniffer'
        alt.write_text(f'#!/bin/sh\necho "alt-sniffer:$*" >> "{self.log}"\n', encoding='utf-8')
        alt.chmod(0o755)
        res = self._run_claim('esb', env_extra={'W1700K_SNIFFER': str(alt)})
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = self.log.read_text(encoding='utf-8').splitlines()
        self.assertEqual(lines[0], 'alt-sniffer:stop')
        self.assertNotIn('sniffer:stop', lines)

    def test_rejects_invalid_and_non_radio_names_without_stopping_anything(self):
        bad_invocations = [
            (),
            ('',),
            ('hub',),
            ('sigwatch',),
            ('gpsview',),
            ('esb-video',),
            ('unknown',),
            ('-h',),
            ('--all',),
            ('../etc/passwd',),
            ('esb;id',),
            ('esb sniffer',),
            ('claim',),
            ('busy',),
            ('esb', 'extra'),
            ('claim', 'esb', 'extra'),
            ('list', 'extra'),
        ]
        for argv in bad_invocations:
            self.log.write_text('', encoding='utf-8')
            res = self._run_claim(*argv)
            self.assertEqual(res.returncode, 2, f'{argv} -> rc={res.returncode}, stderr={res.stderr!r}')
            self.assertEqual(self.log.read_text(encoding='utf-8'), '', f'{argv} must stop nothing')
            self.assertFalse(self.lock_dir.exists())

    def test_failed_peer_stop_aborts_and_releases_lock(self):
        self.stubs['elrs'].write_text(
            f'#!/bin/sh\necho "elrs:fail" >> "{self.log}"\nexit 1\n',
            encoding='utf-8',
        )
        self.stubs['elrs'].chmod(0o755)
        res = self._run_claim('esb')
        self.assertEqual(res.returncode, 1)
        self.assertIn('could not stop', res.stderr)
        self.assertFalse(self.lock_dir.exists())
        self.assertEqual(self.log.read_text(encoding='utf-8').splitlines(), ['sniffer:stop', 'elrs:fail'])

    def test_list_subcommand(self):
        res = self._run_claim('list')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.splitlines(), [svc.id for svc in self.owners])

    def test_busy_subcommand_checks_other_daemons_and_state_only(self):
        fake_bin = self.tmp / 'bin'
        fake_bin.mkdir()
        pidof_stub = fake_bin / 'pidof'
        pidof_stub.write_text(
            '#!/bin/sh\n'
            'for d in "$@"; do\n'
            '  [ "$d" = "${FAKE_BUSY_DAEMON:-}" ] && exit 0\n'
            'done\n'
            'exit 1\n',
            encoding='utf-8',
        )
        pidof_stub.chmod(0o755)
        base_env = {'PATH': f'{fake_bin}:{os.environ["PATH"]}'}

        # Nothing running, no state -> free (rc=1)
        self.assertEqual(self._run_claim('busy', 'esb', env_extra=base_env).returncode, 1)

        # Own daemon running -> still not busy-other (rc=1)
        self.assertEqual(
            self._run_claim('busy', 'esb', env_extra={**base_env, 'FAKE_BUSY_DAEMON': 'w1700k-esbd'}).returncode,
            1,
        )

        # Another radio daemon running -> busy (rc=0)
        self.assertEqual(
            self._run_claim('busy', 'esb', env_extra={**base_env, 'FAKE_BUSY_DAEMON': 'w1700k-specd'}).returncode,
            0,
        )

        # mt7996-stream running -> busy (rc=0)
        self.assertEqual(
            self._run_claim('busy', 'esb', env_extra={**base_env, 'FAKE_BUSY_DAEMON': 'mt7996-stream'}).returncode,
            0,
        )

        # State file owned by self -> free (rc=1); owned by other -> busy (rc=0)
        state = self.tmp / 'state.json'
        state.write_text('{"session": "esb"}\n', encoding='utf-8')
        self.assertEqual(self._run_claim('busy', 'esb', env_extra=base_env).returncode, 1)
        state.write_text('{"session": "radar"}\n', encoding='utf-8')
        self.assertEqual(self._run_claim('busy', 'esb', env_extra=base_env).returncode, 0)

        # Invalid name -> rc=2
        self.assertEqual(self._run_claim('busy', 'hub', env_extra=base_env).returncode, 2)

    def test_stale_lock_recovery_and_concurrent_serialization(self):
        # 1. Stale lock with dead PID is reclaimed cleanly
        self.lock_dir.mkdir()
        (self.lock_dir / 'pid').write_text('999999\n', encoding='utf-8')
        res = self._run_claim('esb')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(self.lock_dir.exists())

        # 2. Concurrent claims serialize cleanly via lockdir
        trace = self.tmp / 'trace.log'
        trace.write_text('', encoding='utf-8')
        self.stubs['sniffer'].write_text(
            f'#!/bin/sh\n'
            f'echo "enter" >> "{trace}"\n'
            f'sleep 0.15\n'
            f'echo "leave" >> "{trace}"\n',
            encoding='utf-8',
        )
        self.stubs['sniffer'].chmod(0o755)
        env = dict(
            os.environ,
            W1700K_RADIO_OWNERS=str(self.owners_file),
            W1700K_RADIO_CLAIM_LOCK=str(self.lock_dir),
            W1700K_STATE=str(self.tmp / 'state.json'),
        )
        for svc in self.owners:
            if svc.radio_env_var:
                env.pop(svc.radio_env_var, None)
        p1 = subprocess.Popen(['sh', str(RADIO_CLAIM), 'esb'], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        p2 = subprocess.Popen(['sh', str(RADIO_CLAIM), 'elrs'], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        out1, err1 = p1.communicate(timeout=15)
        out2, err2 = p2.communicate(timeout=15)
        self.assertEqual(p1.returncode, 0, err1)
        self.assertEqual(p2.returncode, 0, err2)
        self.assertEqual(trace.read_text(encoding='utf-8').splitlines(), ['enter', 'leave', 'enter', 'leave'])
        self.assertFalse(self.lock_dir.exists())

    def test_companion_stop_semantics_preserved_through_real_wrappers(self):
        """Starting w1700k-elrs calls w1700k-radio-claim which calls real w1700k-esb stop,
        which in turn stops w1700k-esb-video (while w1700k-sniffer stop does not stop sigwatch)."""
        fake_bin = self.tmp / 'bin'
        fake_bin.mkdir()
        pidof_stub = fake_bin / 'pidof'
        pidof_stub.write_text('#!/bin/sh\nexit 1\n', encoding='utf-8')
        pidof_stub.chmod(0o755)

        ev_log = self.tmp / 'esb-video.log'
        ev_stub = self.tmp / 'mock-esb-video'
        ev_stub.write_text(f'#!/bin/sh\necho "esb-video:$*" >> "{ev_log}"\n', encoding='utf-8')
        ev_stub.chmod(0o755)

        sw_log = self.tmp / 'sigwatch.log'
        sw_stub = self.tmp / 'mock-sigwatch'
        sw_stub.write_text(f'#!/bin/sh\necho "sigwatch:$*" >> "{sw_log}"\n', encoding='utf-8')
        sw_stub.chmod(0o755)

        esb_run = self.tmp / 'run-esb'
        sniffer_run = self.tmp / 'run-sniffer'
        elrs_run = self.tmp / 'run-elrs'

        env = dict(
            os.environ,
            PATH=f'{fake_bin}:{os.environ["PATH"]}',
            W1700K_RADIO_CLAIM=str(RADIO_CLAIM),
            W1700K_RADIO_CLAIM_LOCK=str(self.lock_dir),
            W1700K_STATE=str(self.tmp / 'state.json'),
            W1700K_ESB=str(OVERLAY / 'usr/sbin/w1700k-esb'),
            W1700K_ESB_RUN=str(esb_run),
            W1700K_ESB_VIDEO=str(ev_stub),
            W1700K_SNIFFER=str(OVERLAY / 'usr/sbin/w1700k-sniffer'),
            W1700K_SNIFFER_RUN=str(sniffer_run),
            W1700K_SIGWATCH=str(sw_stub),
            W1700K_ELRS_RUN=str(elrs_run),
            W1700K_DRONEID='/nonexistent/droneid',
            W1700K_SPECTRUM='/nonexistent/spectrum',
            W1700K_RADAR='/nonexistent/radar',
            W1700K_SDR='/nonexistent/sdr',
            W1700K_TX='/nonexistent/tx',
        )
        res = subprocess.run(['sh', str(OVERLAY / 'usr/sbin/w1700k-elrs'), 'start'],
                             capture_output=True, text=True, env=env, timeout=15)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((elrs_run / 'wanted').exists())
        self.assertTrue((esb_run / 'hold').exists())
        self.assertTrue((sniffer_run / 'hold').exists())
        self.assertEqual(ev_log.read_text(encoding='utf-8').splitlines(), ['esb-video:stop'])
        self.assertFalse(sw_log.exists())


if __name__ == '__main__':
    unittest.main()
