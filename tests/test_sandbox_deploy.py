# SPDX-License-Identifier: MIT
"""Unit tests for tools/sandbox_deploy.py: pre-flash safety gates, atomic pack,
cross-platform path/LF/binary-mode handling, SquashFS tool discovery, and SSH upload verification."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load_sandbox_deploy():
    spec = importlib.util.spec_from_file_location('sandbox_deploy', ROOT / 'tools/sandbox_deploy.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sd = _load_sandbox_deploy()


class SandboxDeploySafetyGatesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-sd-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.scratch = self.tmp / 'scratch'
        self.unit_dir = self.scratch / 'rootfs_new_unit'
        self.prov = self.scratch / 'provision'
        (self.unit_dir / 'root/.ssh').mkdir(parents=True)
        (self.unit_dir / 'etc/w1700k').mkdir(parents=True)
        (self.unit_dir / 'usr/sbin').mkdir(parents=True)
        self.prov.mkdir(parents=True)
        self.auth_bytes = b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyForUnitTests test@example.invalid\n'
        self.net_bytes = b'EXPORT_ADDRESS=10.77.0.1/24\n'
        (self.unit_dir / 'root/.ssh/authorized_keys').write_bytes(self.auth_bytes)
        (self.unit_dir / 'etc/w1700k/network.conf').write_bytes(self.net_bytes)
        (self.prov / 'authorized_keys').write_bytes(self.auth_bytes)
        (self.prov / 'network.conf').write_bytes(self.net_bytes)

    def test_default_scratch_uses_tempdir(self):
        self.assertEqual(
            sd.DEFAULT_SCRATCH.parent,
            Path(os.environ['W1700K_SANDBOX_SCRATCH']).parent
            if os.environ.get('W1700K_SANDBOX_SCRATCH')
            else Path(tempfile.gettempdir()),
        )

    def test_build_firmware_propagates_tx_flag(self):
        calls = []

        def fake_call(cmd, cwd=None, env=None):
            calls.append((cmd, env.get('W1700K_TX')))

        with mock.patch.object(sd.subprocess, 'check_call', side_effect=fake_call):
            sd.cmd_build(['firmware'], with_tx=False)
            sd.cmd_build(['firmware'], with_tx=True)
        self.assertIn('--without-tx', calls[0][0])
        self.assertEqual(calls[0][1], '0')
        self.assertIn('--with-tx', calls[1][0])
        self.assertEqual(calls[1][1], '1')

        with self.assertRaisesRegex(SystemExit, 'requires --with-tx'):
            sd.cmd_build(['tx'], with_tx=False)

    def test_squashfs_tool_discovery_order(self):
        # 1. scratch/sqtools first
        sq_dir = self.scratch / 'sqtools'
        sq_dir.mkdir(parents=True)
        local_tool = sq_dir / 'unsquashfs'
        local_tool.write_text('#!/bin/sh\n', encoding='utf-8')
        self.assertEqual(sd._find_squashfs_tool(self.scratch, 'unsquashfs'), local_tool)

        # 2. Buildroot host/bin fallback
        local_tool.unlink()
        fake_root = self.tmp / 'root'
        br_tool = fake_root / 'platform/build/buildroot/host/bin/unsquashfs'
        br_tool.parent.mkdir(parents=True)
        br_tool.write_text('#!/bin/sh\n', encoding='utf-8')
        with mock.patch.object(sd, 'ROOT', fake_root):
            self.assertEqual(sd._find_squashfs_tool(self.scratch, 'unsquashfs'), br_tool)

        # 3. PATH fallback
        br_tool.unlink()
        with mock.patch.object(sd, 'ROOT', fake_root), \
                mock.patch.object(sd.shutil, 'which', return_value='/usr/bin/unsquashfs'):
            self.assertEqual(sd._find_squashfs_tool(self.scratch, 'unsquashfs'), Path('/usr/bin/unsquashfs'))

        # 4. Clear error when absent everywhere
        with mock.patch.object(sd, 'ROOT', fake_root), \
                mock.patch.object(sd.shutil, 'which', return_value=None):
            with self.assertRaisesRegex(SystemExit, 'Missing required SquashFS tool'):
                sd._find_squashfs_tool(self.scratch, 'unsquashfs')

    def test_verify_ownership_strict_column_and_all_types_and_nonempty(self):
        good_listing = (
            'Parallel unsquashfs: Using 4 processors\n'
            'created 7 files\n'
            'symlink warning: ignored\n'
            'done\n'
            'drwxr-xr-x root/root 100 2026-01-01 00:00 squashfs-root\n'
            '-rw------- root/root 104 2026-01-01 00:00 squashfs-root/root/.ssh/authorized_keys\n'
            'lrwxrwxrwx root/root   7 2026-01-01 00:00 squashfs-root/bin/sh -> busybox\n'
            'crw------- root/root 5,1 2026-01-01 00:00 squashfs-root/dev/console\n'
            'brw-r----- root/root 1,0 2026-01-01 00:00 squashfs-root/dev/ram0\n'
            'prw-r--r-- root/root   0 2026-01-01 00:00 squashfs-root/tmp/fifo\n'
            'srwxr-xr-x root/root   0 2026-01-01 00:00 squashfs-root/tmp/sock\n'
        )
        with mock.patch.object(sd.subprocess, 'check_output', return_value=good_listing):
            self.assertEqual(sd.verify_squashfs_ownership(Path('/bin/unsquashfs'), Path('a.sq')), 7)

        # Output containing only lowercase banner lines (no 10-char mode column) must fail as empty
        with mock.patch.object(sd.subprocess, 'check_output', return_value='Parallel unsquashfs\ndone\ncreated 0 files\n'):
            with self.assertRaisesRegex(SystemExit, 'returned no filesystem entries'):
                sd.verify_squashfs_ownership(Path('/bin/unsquashfs'), Path('a.sq'))

        # Spoofed filename containing ' root/root ' with non-root owner column must fail
        spoofed = 'drwxr-xr-x 1000/1000 0 2026-01-01 00:00 squashfs-root/fake root/root dir\n'
        with mock.patch.object(sd.subprocess, 'check_output', return_value=spoofed):
            with self.assertRaisesRegex(SystemExit, 'non-root files'):
                sd.verify_squashfs_ownership(Path('/bin/unsquashfs'), Path('a.sq'))

        # Non-root FIFO ('p') and socket ('s') must be caught
        for bad_line in (
            'prw-r--r-- 1000/1000 0 2026-01-01 00:00 squashfs-root/tmp/fifo\n',
            'srwxr-xr-x 1000/1000 0 2026-01-01 00:00 squashfs-root/tmp/sock\n',
        ):
            with mock.patch.object(sd.subprocess, 'check_output', return_value=bad_line):
                with self.assertRaisesRegex(SystemExit, 'non-root files'):
                    sd.verify_squashfs_ownership(Path('/bin/unsquashfs'), Path('a.sq'))

    def test_verify_provisioned_inside_squashfs_cat_and_extract_fallback(self):
        def fake_cat(cmd, capture_output=True):
            rel = cmd[-1]
            if rel == 'root/.ssh/authorized_keys':
                return subprocess.CompletedProcess(cmd, 0, stdout=self.auth_bytes, stderr=b'')
            if rel == 'etc/w1700k/network.conf':
                return subprocess.CompletedProcess(cmd, 0, stdout=self.net_bytes, stderr=b'')
            return subprocess.CompletedProcess(cmd, 1, stdout=b'', stderr=b'not found')

        with mock.patch.object(sd.subprocess, 'run', side_effect=fake_cat):
            sd.verify_squashfs_provisioned(Path('/bin/unsquashfs'), Path('a.sq'), self.prov)

        # Mismatching authorized_keys inside SquashFS must abort
        def fake_cat_bad(cmd, capture_output=True):
            rel = cmd[-1]
            data = b'wrong-key\n' if rel == 'root/.ssh/authorized_keys' else self.net_bytes
            return subprocess.CompletedProcess(cmd, 0, stdout=data, stderr=b'')

        with mock.patch.object(sd.subprocess, 'run', side_effect=fake_cat_bad):
            with self.assertRaisesRegex(SystemExit, 'differs from provisioned backup'):
                sd.verify_squashfs_provisioned(Path('/bin/unsquashfs'), Path('a.sq'), self.prov)

        # Fallback when `unsquashfs -cat` is unsupported (both 'invalid option' and 'SYNTAX:' forms)
        def fake_extract(cmd, stdout=None):
            dest = Path(cmd[cmd.index('-d') + 1])
            rel = cmd[-1]
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(self.auth_bytes if 'authorized_keys' in rel else self.net_bytes)

        for err_msg in (b'unsquashfs: invalid option -cat', b'SYNTAX: unsquashfs [options] filesystem'):
            with mock.patch.object(sd.subprocess, 'run',
                                   return_value=subprocess.CompletedProcess([], 1, stdout=b'', stderr=err_msg)), \
                    mock.patch.object(sd.subprocess, 'check_call', side_effect=fake_extract):
                sd.verify_squashfs_provisioned(Path('/bin/unsquashfs'), Path('a.sq'), self.prov)

    @unittest.skipUnless(os.name == 'posix', 'pack is POSIX-only')
    def test_pack_is_atomic_and_preserves_previous_image_on_gate_failure(self):
        out = self.prov / 'rootfs-10.77.0.1.squashfs'
        out.write_bytes(b'PREVIOUS-GOOD-IMAGE')

        sq_dir = self.scratch / 'sqtools'
        sq_dir.mkdir(parents=True)
        for tool_name in ('mksquashfs', 'unsquashfs'):
            p = sq_dir / tool_name
            p.write_text('#!/bin/sh\n', encoding='utf-8')
            p.chmod(0o755)

        def fake_mksquashfs_oversized(cmd):
            Path(cmd[2]).write_bytes(b'X' * (sd.ROOTFS_LIMIT + 1))

        with mock.patch.object(sd.subprocess, 'check_call', side_effect=fake_mksquashfs_oversized):
            with self.assertRaisesRegex(SystemExit, 'exceeds .* limit'):
                sd.cmd_pack(self.scratch, with_tx=False)

        # Previous valid image untouched; no temp dirs left behind in provision/
        self.assertEqual(out.read_bytes(), b'PREVIOUS-GOOD-IMAGE')
        self.assertEqual([p.name for p in self.prov.iterdir() if p.name.startswith('.pack-')], [])

        # Also check LF line endings on generated inittab & no TX line when with_tx=False
        inittab = (self.unit_dir / 'etc/inittab').read_bytes()
        self.assertNotIn(b'\r', inittab)
        self.assertNotIn(b'w1700k-tx', inittab)

    def test_pack_and_bootstrap_refuse_non_posix_and_case_insensitive_macos(self):
        with mock.patch.object(sd.os, 'name', 'nt'):
            with self.assertRaisesRegex(SystemExit, 'requires POSIX'):
                sd.cmd_pack(self.scratch, with_tx=False)
            with self.assertRaisesRegex(SystemExit, 'requires POSIX'):
                sd.cmd_bootstrap(self.scratch, self.tmp / 'base.squashfs')

        sq_dir = self.scratch / 'sqtools'
        sq_dir.mkdir(parents=True)
        for tool_name in ('mksquashfs', 'unsquashfs'):
            (sq_dir / tool_name).write_text('#!/bin/sh\n', encoding='utf-8')
        base = self.tmp / 'base.squashfs'
        base.write_bytes(b'hsqs')

        with mock.patch.object(sd.os, 'name', 'posix'), \
                mock.patch.object(sd.sys, 'platform', 'darwin'), \
                mock.patch.object(sd, '_is_case_sensitive', return_value=False), \
                mock.patch.object(sd, 'verify_squashfs_ownership', return_value=5):
            with self.assertRaisesRegex(SystemExit, 'case-insensitive macOS filesystem'):
                sd.cmd_pack(self.scratch, with_tx=False)
            with self.assertRaisesRegex(SystemExit, 'case-insensitive macOS filesystem'):
                sd.cmd_bootstrap(self.scratch, base)

    def test_pack_firmware_writes_lf_manifest(self):
        fake_root = self.tmp / 'repo'
        fw_dir = fake_root / 'firmware/build'
        fw_dir.mkdir(parents=True)
        payload = b'PATCHBYTES'
        sha = hashlib.sha256(payload).hexdigest()
        (fw_dir / 'w1700k_rom_patch.bin').write_bytes(payload)
        meta = {
            'schema': 4,
            'rom': {'base': 0x800000, 'size': 0x10000, 'sha256': ['0' * 64]},
            'containers': [{'role': 'patch', 'file': 'w1700k_rom_patch.bin', 'size': len(payload), 'sha256': sha, 'flags': []}],
        }
        (fw_dir / 'firmware.json').write_text(json.dumps(meta), encoding='utf-8')
        with mock.patch.object(sd, 'ROOT', fake_root):
            sd.pack_firmware(self.unit_dir)
        manifest = (self.unit_dir / 'usr/share/w1700k/firmware/manifest').read_bytes()
        self.assertNotIn(b'\r', manifest)
        self.assertIn(f"IMAGES='patch w1700k_rom_patch.bin {sha}'\n".encode(), manifest)

    def test_drain_channel_handles_split_packets_and_exact_sha_match(self):
        sha = 'a' * 64

        class FakeChannel:
            def __init__(self, chunks, rc=0):
                self._chunks = list(chunks)
                self._rc = rc

            def recv(self, _n):
                return self._chunks.pop(0) if self._chunks else b''

            def recv_stderr_ready(self):
                return False

            def recv_exit_status(self):
                return self._rc

            def exec_command(self, cmd):
                self.cmd = cmd

            def close(self):
                self.closed = True

        ch = FakeChannel([sha[:20].encode(), sha[20:].encode(), b'  /work/system-update.squashfs\n'])
        rc, out, err = sd._drain_channel(ch)
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip().split()[0], sha)
        self.assertEqual(err, '')

        # ssh_run must also drain via _drain_channel to avoid stdout/stderr deadlock
        ch2 = FakeChannel([b'hello\n'], rc=0)
        fake_client = mock.Mock()
        fake_client.get_transport.return_value.open_session.return_value = ch2
        rc2, out2, err2 = sd.ssh_run(fake_client, 'echo hello')
        self.assertEqual((rc2, out2, err2), (0, 'hello\n', ''))
        self.assertEqual(ch2.cmd, 'echo hello')
        self.assertTrue(ch2.closed)

    def test_cmd_push_re_verifies_provisioned_gate_before_ssh(self):
        img = self.prov / 'rootfs-10.77.0.1.squashfs'
        img.write_bytes(b'hsqs-small-image')
        sq_dir = self.scratch / 'sqtools'
        sq_dir.mkdir(parents=True)
        (sq_dir / 'unsquashfs').write_text('#!/bin/sh\n', encoding='utf-8')

        with mock.patch.object(sd, 'verify_squashfs_ownership', return_value=5), \
                mock.patch.object(sd, 'verify_squashfs_provisioned', side_effect=SystemExit('SAFETY ABORT: mismatch')), \
                mock.patch.object(sd, 'ssh_connect') as mock_ssh:
            with self.assertRaisesRegex(SystemExit, 'SAFETY ABORT: mismatch'):
                sd.cmd_push(self.scratch, '10.77.0.1', self.tmp / 'key')
        mock_ssh.assert_not_called()

    def test_ssh_connect_uses_o_binary_when_present(self):
        key_file = self.tmp / 'id_ed25519'
        key_file.write_bytes(b'KEY-LINE-1\nKEY-LINE-2\n')
        real_open = os.open
        seen_flags = []

        def spy_open(path, flags, mode=0o777, **kwargs):
            if str(path).endswith('/id') or str(path).endswith('\\id'):
                seen_flags.append(flags)
            return real_open(path, flags & ~0x8000, mode, **kwargs)

        fake_client = mock.MagicMock()
        fake_paramiko = mock.Mock(SSHClient=mock.Mock(return_value=fake_client), AutoAddPolicy=mock.Mock())
        with mock.patch.object(sd, 'paramiko', fake_paramiko), \
                mock.patch.object(sd.os, 'O_BINARY', 0x8000, create=True), \
                mock.patch.object(sd.os, 'open', side_effect=spy_open):
            sd.ssh_connect('10.77.0.1', key_file)
        self.assertTrue(seen_flags and (seen_flags[0] & 0x8000))
        fake_client.connect.assert_called_once()


if __name__ == '__main__':
    unittest.main()
