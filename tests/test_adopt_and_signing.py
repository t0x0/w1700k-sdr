# SPDX-License-Identifier: MIT
"""Unit and E2E tests for T1-13:
  1. Pure-Python RFC 8032 Ed25519 implementation & release signing/verification
     (`tools/release_sign.py`) against official RFC 8032 Section 7.1 test vectors,
     `w1700k-update.tar` (embedded & sidecar `manifest.sig`), and standalone `rootfs.squashfs`
     (valid PASS, tampered manifest/payload/sig FAIL, wrong pubkey FAIL, OpenSSH `.pub` PASS).
  2. Opt-in `init/flash.py --verify-key` integration (backward-compatible when omitted;
     blocks tampered bundles/images or wrong pubkey before touching the unit).
  3. Second-workstation SSH unit adoption (`init/adopt.py` + `init/initkit/adopt.py`) with
     mocked SSH: strictly read-only `/dev/mtdXro` calibration serial & `system-update status-ro`
     (ZERO `/durable` or RW NAND commands), zero calibration-secret leakage, `--dry-run`,
     `--unit` mismatch guard, `--host-key-fingerprint` pin, conflict guard/`--force`, and
     seamless `config.pick_unit()` + `remote.Link()` compatibility for `init/flash.py --rootfs --ssh`.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'init'))
sys.path.insert(0, str(ROOT / 'tools'))

import release_sign                               # noqa: E402
from initkit import adopt, bundle, config, provision, remote  # noqa: E402
from initkit.console import StepFailed            # noqa: E402


def _make_dropbear_ed25519(seed: bytes) -> tuple[bytes, str]:
    """Build a valid Dropbear Ed25519 private key binary & matching OpenSSH public key line."""
    pub = release_sign.ed25519_public_key(seed)
    secret64 = seed + pub
    wire_str = lambda b: struct.pack('>I', len(b)) + b  # noqa: E731
    dropbear_key = wire_str(b'ssh-ed25519') + wire_str(secret64)
    pub_line = provision.host_public_key(dropbear_key).decode('ascii')
    return dropbear_key, pub_line


def _openssh_ed25519_pub(pub32: bytes, comment: str = 'test@example.invalid') -> str:
    wire_str = lambda b: struct.pack('>I', len(b)) + b  # noqa: E731
    blob = wire_str(b'ssh-ed25519') + wire_str(pub32)
    return f'ssh-ed25519 {base64.b64encode(blob).decode("ascii")} {comment}'


class Ed25519AndReleaseSigningTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-t113-sign-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_rfc8032_section_7_1_vectors_and_malleability_rejection(self):
        # Official RFC 8032 Section 7.1 Test Vectors 1, 2, 3
        vectors = [
            (
                '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
                'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
                '',
                'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
                '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
            ),
            (
                '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
                '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
                '72',
                '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da'
                '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
            ),
            (
                'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
                'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
                'af82',
                '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac'
                '18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
            ),
        ]
        for seed_hex, pub_hex, msg_hex, sig_hex in vectors:
            seed = bytes.fromhex(seed_hex)
            pub = bytes.fromhex(pub_hex)
            msg = bytes.fromhex(msg_hex)
            sig = bytes.fromhex(sig_hex)

            self.assertEqual(release_sign.ed25519_public_key(seed), pub)
            self.assertEqual(release_sign.ed25519_sign(seed, msg), sig)
            self.assertTrue(release_sign.ed25519_verify(pub, msg, sig))

            # Flip 1 bit in signature -> must fail
            bad_sig = bytes([sig[0] ^ 1]) + sig[1:]
            self.assertFalse(release_sign.ed25519_verify(pub, msg, bad_sig))

            # Flip 1 bit in message -> must fail
            self.assertFalse(release_sign.ed25519_verify(pub, msg + b'\x00', sig))

            # Non-canonical S >= L (malleable signature) -> must fail
            s_val = int.from_bytes(sig[32:], 'little')
            malleable = sig[:32] + (s_val + release_sign._L).to_bytes(32, 'little')
            self.assertFalse(release_sign.ed25519_verify(pub, msg, malleable))

        # Small-order public keys (identity point + order-2 point) must be rejected everywhere
        identity = bytes([1]) + bytes(31)
        order2 = (release_sign._P - 1).to_bytes(32, 'little')
        for weak in (identity, order2):
            self.assertFalse(release_sign.ed25519_verify(weak, b'anything', weak + bytes(32)))
            self.assertFalse(release_sign.ed25519_verify(weak, b'anything', identity + bytes(32)))
            with self.assertRaises(release_sign.SignatureError):
                release_sign.load_public_key(release_sign.format_public_key(weak))
            with self.assertRaises(release_sign.SignatureError):
                release_sign.load_public_key(weak.hex())

    def test_duplicate_tar_members_and_oversized_member_rejected(self):
        seed, pub = release_sign.generate_keypair()
        tar_path = self.tmp / 'dup.tar'
        loader_bytes = b'LOADER_DATA'
        root_bytes = b'hsqsROOT_DATA'
        bundle.write(tar_path, loader_bytes, root_bytes, config.partitions.GEOMETRY)
        release_sign.sign_artifacts(seed, [tar_path], embed=True)

        # Inject a duplicate rootfs.squashfs member (before the signed one)
        with tarfile.open(tar_path, 'r:') as src:
            members = [(m.name, src.extractfile(m).read()) for m in src.getmembers()]
        dup_tar = self.tmp / 'crafted-dup.tar'
        with tarfile.open(dup_tar, 'w', format=tarfile.USTAR_FORMAT) as dst:
            evil = tarfile.TarInfo('rootfs.squashfs')
            evil.size = 8
            evil.mode = 0o644
            dst.addfile(evil, io.BytesIO(b'EVILROOT'))
            for name, blob in members:
                ti = tarfile.TarInfo(name)
                ti.size = len(blob)
                ti.mode = 0o644
                dst.addfile(ti, io.BytesIO(blob))

        with self.assertRaises(release_sign.SignatureError) as cm_sig:
            release_sign.verify_bundle(dup_tar, pub)
        self.assertIn('duplicate', str(cm_sig.exception).lower())

        with self.assertRaises(StepFailed) as cm_b:
            bundle.read(dup_tar)
        self.assertIn('duplicate', str(cm_b.exception).lower())

        # Oversized member (> BUNDLE_MEMBER_LIMIT) rejected before .read()
        with mock.patch.object(release_sign, 'BUNDLE_MEMBER_LIMIT', 16):
            with self.assertRaises(release_sign.SignatureError) as cm_sz:
                release_sign.verify_bundle(tar_path, pub)
            self.assertIn('limit', str(cm_sz.exception).lower())

    def test_cli_keygen_sign_verify_bundle_embedded_and_sidecar(self):
        key_prefix = self.tmp / 'relkey'
        other_prefix = self.tmp / 'otherkey'
        r1 = subprocess.run([sys.executable, str(ROOT / 'tools/release_sign.py'),
                             'keygen', '--out', str(key_prefix)],
                            capture_output=True, text=True, check=True)
        self.assertIn('SHA256:', r1.stdout)
        priv_path = Path(f'{key_prefix}.key')
        pub_path = Path(f'{key_prefix}.pub')
        self.assertEqual(stat.S_IMODE(priv_path.stat().st_mode), 0o600)

        # Refuses overwrite without --force
        r_dup = subprocess.run([sys.executable, str(ROOT / 'tools/release_sign.py'),
                                'keygen', '--out', str(key_prefix)],
                               capture_output=True, text=True)
        self.assertNotEqual(r_dup.returncode, 0)

        # Second keypair for wrong-pubkey tests
        subprocess.run([sys.executable, str(ROOT / 'tools/release_sign.py'),
                        'keygen', '--out', str(other_prefix)],
                       capture_output=True, text=True, check=True)
        wrong_pub = Path(f'{other_prefix}.pub')

        # Build a valid w1700k-update.tar bundle
        tar_path = self.tmp / 'w1700k-update.tar'
        loader_bytes = b'\xd0\x0d\xfe\xed' + b'LOADER_TEST_PAYLOAD' * 16
        root_bytes = b'hsqs' + b'ROOTFS_TEST_PAYLOAD' * 64
        bundle.write(tar_path, loader_bytes, root_bytes, config.partitions.GEOMETRY)

        # 1. Sidecar signing & verification PASS
        subprocess.run([sys.executable, str(ROOT / 'tools/release_sign.py'),
                        'sign', '--key', str(priv_path), str(tar_path)],
                       capture_output=True, text=True, check=True)
        sig_sidecar = Path(f'{tar_path}.sig')
        self.assertTrue(sig_sidecar.is_file())

        r_ok = subprocess.run([sys.executable, str(ROOT / 'tools/release_sign.py'),
                               'verify', '--key', str(pub_path), str(tar_path)],
                              capture_output=True, text=True, check=True)
        self.assertIn('VERIFIED OK', r_ok.stdout)

        # OpenSSH ssh-ed25519 public key format ALSO verifies cleanly
        pub_bytes = release_sign.load_public_key(pub_path)
        ssh_pub_file = self.tmp / 'release.openssh.pub'
        ssh_pub_file.write_text(_openssh_ed25519_pub(pub_bytes) + '\n', encoding='utf-8')
        r_ssh_pub = subprocess.run([sys.executable, str(ROOT / 'tools/release_sign.py'),
                                    'verify', '--key', str(ssh_pub_file), str(tar_path)],
                                   capture_output=True, text=True, check=True)
        self.assertIn('VERIFIED OK', r_ssh_pub.stdout)

        # Wrong public key -> FAIL
        r_wrong = subprocess.run([sys.executable, str(ROOT / 'tools/release_sign.py'),
                                  'verify', '--key', str(wrong_pub), str(tar_path)],
                                 capture_output=True, text=True)
        self.assertNotEqual(r_wrong.returncode, 0)

        # Tampered manifest.sig -> FAIL
        tampered_sig = self.tmp / 'tampered.sig'
        doc = json.loads(sig_sidecar.read_text())
        doc['manifest']['files']['rootfs.squashfs']['bytes'] += 1
        tampered_sig.write_text(json.dumps(doc))
        r_tamp_m = subprocess.run([sys.executable, str(ROOT / 'tools/release_sign.py'),
                                   'verify', '--key', str(pub_path), '--sig', str(tampered_sig), str(tar_path)],
                                  capture_output=True, text=True)
        self.assertNotEqual(r_tamp_m.returncode, 0)

        # 2. Embedded manifest.sig inside w1700k-update.tar -> PASS & bundle.read() compatible
        sig_sidecar.unlink()
        subprocess.run([sys.executable, str(ROOT / 'tools/release_sign.py'),
                        'sign', '--key', str(priv_path), '--embed', str(tar_path)],
                       capture_output=True, text=True, check=True)
        manifest_read, files_read = bundle.read(tar_path)
        self.assertEqual(files_read[bundle.ROOT], root_bytes)
        self.assertEqual(files_read[bundle.LOADER], loader_bytes)
        self.assertEqual(manifest_read['format'], bundle.FORMAT)

        r_emb_ok = subprocess.run([sys.executable, str(ROOT / 'tools/release_sign.py'),
                                   'verify', '--key', str(pub_path), str(tar_path)],
                                  capture_output=True, text=True, check=True)
        self.assertIn('VERIFIED OK', r_emb_ok.stdout)

        # Tamper rootfs payload inside embedded-signed bundle (recomputing inner manifest.json!) -> FAIL
        tampered_tar = self.tmp / 'tampered-update.tar'
        with tarfile.open(tar_path, 'r:') as src:
            emb_sig = src.extractfile('manifest.sig').read()
        bad_root = root_bytes[:-1] + bytes([root_bytes[-1] ^ 0xff])
        bundle.write(tampered_tar, loader_bytes, bad_root, config.partitions.GEOMETRY)
        with tarfile.open(tampered_tar, 'r:') as src:
            items = [(m.name, src.extractfile(m).read()) for m in src.getmembers()]
        items.append(('manifest.sig', emb_sig))
        with tarfile.open(tampered_tar, 'w', format=tarfile.USTAR_FORMAT) as dst:
            for name, blob in items:
                ti = tarfile.TarInfo(name)
                ti.size = len(blob)
                ti.mode = 0o644
                dst.addfile(ti, io.BytesIO(blob))

        r_tamp_p = subprocess.run([sys.executable, str(ROOT / 'tools/release_sign.py'),
                                   'verify', '--key', str(pub_path), str(tampered_tar)],
                                  capture_output=True, text=True)
        self.assertNotEqual(r_tamp_p.returncode, 0)

    def test_standalone_rootfs_signing_and_flash_verify_key_gate(self):
        seed, pub = release_sign.generate_keypair()
        _, wrong_pub = release_sign.generate_keypair()
        pub_file = self.tmp / 'release.pub'
        wrong_pub_file = self.tmp / 'wrong.pub'
        pub_file.write_text(release_sign.format_public_key(pub), encoding='utf-8')
        wrong_pub_file.write_text(release_sign.format_public_key(wrong_pub), encoding='utf-8')

        img_dir = self.tmp / 'images'
        img_dir.mkdir()
        rootfs = img_dir / 'rootfs.squashfs'
        rootfs.write_bytes(b'hsqs' + b'A' * 4096)

        sig_path, _ = release_sign.sign_artifacts(seed, [rootfs])
        self.assertEqual(sig_path, img_dir / 'manifest.sig')

        # Valid verification passes through remote.verify_release_images
        remote.verify_release_images(str(pub_file), files=[rootfs])

        # Wrong public key fails loudly with StepFailed
        with self.assertRaises(StepFailed):
            remote.verify_release_images(str(wrong_pub_file), files=[rootfs])

        # Tampered rootfs fails loudly with StepFailed
        rootfs.write_bytes(b'hsqs' + b'B' * 4096)
        with self.assertRaises(StepFailed):
            remote.verify_release_images(str(pub_file), files=[rootfs])

        # Backward compatibility: verify_key=None is a no-op
        remote.verify_release_images(None, files=[rootfs])

        # CLI init/flash.py --verify-key aborts BEFORE touching SSH/unit on tampered bundle
        tar_path = self.tmp / 'bundle.tar'
        bundle.write(tar_path, b'LOADER', b'hsqsROOT', config.partitions.GEOMETRY)
        release_sign.sign_artifacts(seed, [tar_path], embed=True)

        spec = importlib.util.spec_from_file_location('w1700k_flash', ROOT / 'init/flash.py')
        flash_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(flash_mod)

        # Wrong pubkey via init/flash.py --bundle --verify-key exits non-zero before Link()
        with mock.patch.object(remote, 'Link', side_effect=AssertionError('must not open SSH on bad sig')):
            with self.assertRaises(SystemExit) as cm:
                flash_mod.main(['--bundle', str(tar_path), '--verify-key', str(wrong_pub_file),
                                '--data-dir', str(self.tmp / 'data')])
            self.assertIn('signature verification failed', str(cm.exception))

        # Valid signature passes verification and proceeds to config.pick_unit
        with mock.patch.object(remote, 'Link', side_effect=RuntimeError('reached-after-verify')):
            udir = config.unit_dir(self.tmp / 'data', 'W1700KTEST0001')
            udir.mkdir(parents=True)
            with mock.patch.object(provision, 'provision', return_value=(rootfs, 'ssh-ed25519 AAAA')):
                with self.assertRaises(SystemExit) as cm_ok:
                    flash_mod.main(['--bundle', str(tar_path), '--verify-key', str(pub_file),
                                    '--data-dir', str(self.tmp / 'data')])
                self.assertIn('reached-after-verify', str(cm_ok.exception))

        # Fail-closed --verify-key: --detect-only and standalone --durable rejected with exit 2
        for bad_args in (
            ['--detect-only', '--verify-key', str(pub_file)],
            ['--durable', '--verify-key', str(pub_file)],
        ):
            with self.assertRaises(SystemExit) as cm_fc:
                flash_mod.main(bad_args)
            self.assertEqual(cm_fc.exception.code, 2, f'expected parser error for {bad_args}')

        # --recovery --verify-key verifies RECOVERY_FIT before calling update.run()
        rec_fit = img_dir / 'w1700k-recovery.itb'
        rec_fit.write_bytes(b'\xd0\x0d\xfe\xedRECOVERY')
        rec_sig, _ = release_sign.sign_artifacts(seed, [rec_fit], out_path=img_dir / 'rec.sig')
        with mock.patch.object(config, 'RECOVERY_FIT', rec_fit), \
                mock.patch.object(flash_mod.update, 'run', side_effect=RuntimeError('reached-recovery')) as m_run:
            # Wrong pubkey fails BEFORE update.run
            with self.assertRaises(SystemExit) as cm_rb:
                flash_mod.main(['--recovery', '--verify-key', str(wrong_pub_file), '--sig', str(rec_sig)])
            self.assertIn('signature verification failed', str(cm_rb.exception))
            m_run.assert_not_called()

            # Valid pubkey passes verification and reaches update.run
            with self.assertRaises(SystemExit) as cm_ro:
                flash_mod.main(['--recovery', '--verify-key', str(pub_file), '--sig', str(rec_sig)])
            self.assertIn('reached-recovery', str(cm_ro.exception))


class FakeSshRunner:
    """Deterministic mocked SSH transport verifying zero NAND-write / durable commands."""

    def __init__(
        self,
        host_pub: str,
        board: bytes = b'w1700k\x00',
        dt_serial: bytes = b'',
        proc_mtd: bytes = (
            b'dev:    size   erasesize  name\n'
            b'mtd0: 00080000 00040000 "bl2"\n'
            b'mtd1: 00380000 00040000 "fip"\n'
            b'mtd2: 00200000 00040000 "calibration"\n'
            b'mtd3: 07900000 00040000 "ubi"\n'
        ),
        cal_window: bytes | None = None,
        network_conf: bytes = b'EXPORT_ADDRESS=10.77.0.1/24\n',
        authorized_keys: bytes = b'',
        dropbear_key: bytes = b'',
        status_ro: bytes = b'',
    ):
        self.host_pub = host_pub
        self.board = board
        self.dt_serial = dt_serial
        self.proc_mtd = proc_mtd
        self.cal_window = cal_window if cal_window is not None else b''
        self.network_conf = network_conf
        self.authorized_keys = authorized_keys
        self.dropbear_key = dropbear_key
        self.status_ro = status_ro
        self.commands: list[str] = []
        self.pinned_kh: Path | None = None

    def scan_host_key(self) -> str:
        return self.host_pub

    def set_pinned_known_hosts(self, path: Path) -> None:
        self.pinned_kh = path

    def run_bytes(self, command: str, timeout: int = 30) -> tuple[int, bytes, bytes]:
        self.commands.append(command)
        # Strictly forbid any durable mount or writable NAND command during adoption!
        for forbidden in ('durable-run', 'durable-open', 'ubiattach', 'system-update status\n',
                          'system-update status ', 'of=/dev/mtd'):
            if forbidden in command and 'status-ro' not in command:
                raise AssertionError(f'adopt must NEVER run NAND-writing command: {command!r}')
        if 'w1700k,board' in command:
            return 0, self.board, b''
        if 'w1700k,serial' in command:
            return 0, self.dt_serial, b''
        if command == 'cat /proc/mtd':
            return 0, self.proc_mtd, b''
        if 'dd if=/dev/mtd2ro' in command:
            return 0, self.cal_window, b''
        if '/etc/w1700k/network.conf' in command:
            return 0, self.network_conf, b''
        if '/root/.ssh/authorized_keys' in command:
            return 0, self.authorized_keys, b''
        if provision.HOST_KEY in command:
            return 0, self.dropbear_key, b''
        if 'system-update status-ro' in command:
            return 0, self.status_ro, b''
        return 1, b'', b'unexpected command'


class UnitAdoptionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-t113-adopt-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data_dir = self.tmp / 'data'
        self.seed = bytes(range(32))
        self.dropbear_key, self.host_pub = _make_dropbear_ed25519(self.seed)
        self.host_fp = provision.fingerprint(self.host_pub.encode('ascii'))
        _, user_pub = release_sign.generate_keypair()
        self.auth_key_line = (_openssh_ed25519_pub(user_pub) + '\n').encode('ascii')
        self.serial = 'W1700KTEST000001'
        self.running_sha = hashlib.sha256(b'running-rootfs-image').hexdigest()
        cal = (
            b'wifi_psk=CALIBRATION_SECRET_NEVER_LEAK\n'
            + f'serial_number={self.serial}\x00\n'.encode('ascii')
            + b'admin_pass=DO_NOT_SAVE_THIS\n'
        )
        self.cal_window = cal + b'\xff' * (2048 - len(cal))

    def _make_runner(self, **overrides) -> FakeSshRunner:
        kwargs = dict(
            host_pub=self.host_pub,
            cal_window=self.cal_window,
            authorized_keys=self.auth_key_line,
            dropbear_key=self.dropbear_key,
            status_ro=f'running={self.running_sha}\nota_pending=0\nconfirmed=1\n'.encode('ascii'),
        )
        kwargs.update(overrides)
        return FakeSshRunner(**kwargs)

    def test_adopt_from_calibration_mtd_initializes_unit_dir_for_flash_ssh(self):
        runner = self._make_runner()
        res = adopt.adopt_unit(
            host='10.77.0.1',
            data_dir=self.data_dir,
            expected_host_fp=self.host_fp,
            runner=runner,
        )

        # Verify strictly read-only MTD & status-ro commands (0 durable calls)
        self.assertTrue(any('dd if=/dev/mtd2ro bs=2048 count=1' in c for c in runner.commands))
        self.assertTrue(any('system-update status-ro' in c for c in runner.commands))
        for cmd in runner.commands:
            self.assertNotIn('durable', cmd)

        self.assertEqual(res.serial, self.serial)
        self.assertEqual(res.board, 'w1700k')
        self.assertEqual(res.export_address, '10.77.0.1')
        self.assertEqual(res.running_rootfs_sha256, self.running_sha)
        self.assertEqual(res.host_key_fingerprint, self.host_fp)
        self.assertTrue(res.has_dropbear_host_key)
        self.assertFalse(res.dry_run)

        udir = config.unit_dir(self.data_dir, self.serial)
        self.assertEqual(config.pick_unit(self.data_dir), self.serial)
        self.assertEqual((udir / provision.HOST_KEY).read_bytes(), self.dropbear_key)
        self.assertEqual(stat.S_IMODE((udir / provision.HOST_KEY).stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((udir / 'authorized_keys').stat().st_mode), 0o600)
        self.assertIn('EXPORT_ADDRESS=10.77.0.1/24', (udir / provision.NETWORK).read_text())

        kh = (udir / provision.KNOWN_HOSTS).read_text()
        self.assertIn(f'10.77.0.1 {self.host_pub}', kh)
        self.assertIn(f'192.168.1.1 {self.host_pub}', kh)

        # Zero calibration secrets leaked into any file in the unit directory!
        for path in udir.iterdir():
            raw = path.read_bytes()
            self.assertNotIn(b'CALIBRATION_SECRET_NEVER_LEAK', raw, path.name)
            self.assertNotIn(b'DO_NOT_SAVE_THIS', raw, path.name)

        meta = json.loads((udir / 'adopted.json').read_text())
        self.assertEqual(meta['serial'], self.serial)
        self.assertEqual(meta['running_rootfs_sha256'], self.running_sha)

        # Seamless init/flash.py --rootfs --ssh Link() integration
        settings = type('S', (), {'device_ip': '10.77.0.1', 'data_dir': self.data_dir})()
        link = remote.Link(settings, udir)
        self.assertIn(f'UserKnownHostsFile={udir / provision.KNOWN_HOSTS}', link.argv)
        self.assertIn('root@10.77.0.1', link.argv)

    def test_adopt_dry_run_writes_zero_files(self):
        runner = self._make_runner()
        res = adopt.adopt_unit(host='10.77.0.1', data_dir=self.data_dir, dry_run=True, runner=runner)
        self.assertTrue(res.dry_run)
        self.assertEqual(res.serial, self.serial)
        self.assertFalse(self.data_dir.exists(), '--dry-run must not create any local files or dirs')

    def test_adopt_guards_serial_mismatch_fingerprint_and_host_key_conflict(self):
        # 1. --unit mismatch rejected
        with self.assertRaises(StepFailed) as cm:
            adopt.adopt_unit(host='10.77.0.1', data_dir=self.data_dir,
                             expected_serial='W1700KTEST999999', runner=self._make_runner())
        self.assertIn('serial mismatch', str(cm.exception))

        # 2. --host-key-fingerprint mismatch rejected BEFORE running any SSH command
        runner_fp = self._make_runner()
        with self.assertRaises(StepFailed) as cm_fp:
            adopt.adopt_unit(host='10.77.0.1', data_dir=self.data_dir,
                             expected_host_fp='SHA256:WRONGFINGERPRINT', runner=runner_fp)
        self.assertIn('fingerprint mismatch', str(cm_fp.exception))
        self.assertEqual(runner_fp.commands, [], 'must abort before executing any SSH command')

        # 3. Dropbear host key on disk mismatching presented SSH host key rejected
        other_dk, _ = _make_dropbear_ed25519(bytes(range(32, 64)))
        with self.assertRaises(StepFailed) as cm_dk:
            adopt.adopt_unit(host='10.77.0.1', data_dir=self.data_dir,
                             runner=self._make_runner(dropbear_key=other_dk))
        self.assertIn('does not match presented SSH host key', str(cm_dk.exception))

        # 4. Existing unit dir with a different host key refused unless --force
        adopt.adopt_unit(host='10.77.0.1', data_dir=self.data_dir, runner=self._make_runner())
        new_dk, new_pub = _make_dropbear_ed25519(bytes(range(64, 96)))
        with self.assertRaises(StepFailed) as cm_conf:
            adopt.adopt_unit(host='10.77.0.1', data_dir=self.data_dir,
                             runner=self._make_runner(host_pub=new_pub, dropbear_key=new_dk))
        self.assertIn('--force', str(cm_conf.exception))

        # With --force, replaces host key cleanly
        res_force = adopt.adopt_unit(host='10.77.0.1', data_dir=self.data_dir, force=True,
                                     runner=self._make_runner(host_pub=new_pub, dropbear_key=new_dk))
        self.assertEqual(res_force.host_public_key, new_pub)
        self.assertEqual((config.unit_dir(self.data_dir, self.serial) / provision.HOST_KEY).read_bytes(), new_dk)

        # 5. known_hosts-only conflict check (prior adoption had NO dropbear private key)
        data_kh_only = self.tmp / 'data-kh-only'
        adopt.adopt_unit(host='10.77.0.1', data_dir=data_kh_only,
                         runner=self._make_runner(dropbear_key=b''))
        udir_kh = config.unit_dir(data_kh_only, self.serial)
        self.assertFalse((udir_kh / provision.HOST_KEY).exists())
        self.assertTrue((udir_kh / provision.KNOWN_HOSTS).is_file())
        with self.assertRaises(StepFailed) as cm_khc:
            adopt.adopt_unit(host='10.77.0.1', data_dir=data_kh_only,
                             runner=self._make_runner(host_pub=new_pub, dropbear_key=b''))
        self.assertIn('--force', str(cm_khc.exception))

    def test_adopt_nonstandard_port_known_hosts_and_host_option_injection(self):
        # Reject option-injected host and invalid port numbers
        for bad_host in ('-oProxyCommand=evil', '--help', '10.77.0.1 bad', ''):
            with self.assertRaises(StepFailed):
                adopt.adopt_unit(host=bad_host, data_dir=self.data_dir, runner=self._make_runner())
        for bad_port in (0, -1, 65536, 99999):
            with self.assertRaises(StepFailed):
                adopt.adopt_unit(host='10.77.0.1', port=bad_port, data_dir=self.data_dir,
                                 runner=self._make_runner())

        # Non-22 port formats [host]:port in both pinned tmp known_hosts and saved known_hosts
        captured_tmp_kh: list[str] = []
        runner = self._make_runner()
        orig_set_kh = runner.set_pinned_known_hosts

        def capture_kh(p: Path) -> None:
            captured_tmp_kh.append(p.read_text(encoding='utf-8'))
            orig_set_kh(p)

        runner.set_pinned_known_hosts = capture_kh
        adopt.adopt_unit(host='10.77.0.1', port=2222, data_dir=self.data_dir, runner=runner)
        self.assertTrue(captured_tmp_kh and f'[10.77.0.1]:2222 {self.host_pub}' in captured_tmp_kh[0])
        saved_kh = (config.unit_dir(self.data_dir, self.serial) / provision.KNOWN_HOSTS).read_text()
        self.assertIn(f'[10.77.0.1]:2222 {self.host_pub}', saved_kh)

        # SshRunner uses '--' before host in ssh-keyscan and matches [host]:port in --known-hosts
        kh_file = self.tmp / 'custom_kh'
        kh_file.write_text(f'[10.77.0.1]:2222 {self.host_pub}\n', encoding='utf-8')
        real_runner = adopt.SshRunner('10.77.0.1', port=2222, known_hosts=kh_file)
        self.assertEqual(real_runner.scan_host_key(), self.host_pub)

        real_runner2 = adopt.SshRunner('10.77.0.1', port=2222)
        fake_res = subprocess.CompletedProcess([], 0, stdout=f'[10.77.0.1]:2222 {self.host_pub}\n', stderr='')
        with mock.patch.object(subprocess, 'run', return_value=fake_res) as m_sub:
            self.assertEqual(real_runner2.scan_host_key(), self.host_pub)
            argv = m_sub.call_args[0][0]
            self.assertIn('--', argv)
            self.assertEqual(argv[argv.index('--') + 1], '10.77.0.1')

    def test_adopt_cli_entrypoint_dry_run(self):
        spec = importlib.util.spec_from_file_location('w1700k_adopt_cli', ROOT / 'init/adopt.py')
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)

        runner = self._make_runner()
        with mock.patch.object(adopt, 'SshRunner', return_value=runner):
            rc = cli.main(['--host', '10.77.0.1', '--data-dir', str(self.data_dir), '--dry-run'])
        self.assertEqual(rc, 0)
        self.assertFalse(self.data_dir.exists())


if __name__ == '__main__':
    unittest.main()
