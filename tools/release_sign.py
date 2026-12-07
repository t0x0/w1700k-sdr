#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Ed25519 release bundle signing & verification for W1700K SDR (pure Python, RFC 8032).

Zero external dependencies: uses only Python's standard library (`hashlib.sha512`, `secrets`,
arbitrary-precision integers) so signing and verification work identically on air-gapped
Linux, macOS, and Windows hosts.

Examples:
    uv run tools/release_sign.py keygen --out release-signing
    uv run tools/release_sign.py sign --key release-signing.key platform/build/images/w1700k-update.tar --embed
    uv run tools/release_sign.py sign --key release-signing.key platform/build/images/rootfs.squashfs
    uv run tools/release_sign.py verify --key release-signing.pub platform/build/images/w1700k-update.tar
    uv run tools/release_sign.py verify --key release-signing.pub platform/build/images/rootfs.squashfs
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import struct
import sys
import tarfile

# ---- Pure-Python RFC 8032 Ed25519 ---------------------------------------------------------------

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)  # sqrt(-1) mod p

_BY = (4 * pow(5, _P - 2, _P)) % _P


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    y2 = (y * y) % _P
    x2 = ((y2 - 1) * pow((_D * y2 + 1) % _P, _P - 2, _P)) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BX = _recover_x(_BY, 0)
assert _BX is not None
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_NEUTRAL = (0, 1, 1, 0)


def _point_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(s: int, p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    r = _NEUTRAL
    q = p
    while s > 0:
        if s & 1:
            r = _point_add(r, q)
        q = _point_add(q, q)
        s >>= 1
    return r


def _point_encode(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zi = pow(z, _P - 2, _P)
    xn = (x * zi) % _P
    yn = (y * zi) % _P
    return (yn | ((xn & 1) << 255)).to_bytes(32, 'little')


def _point_decode(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    val = int.from_bytes(data, 'little')
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _point_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _clamp(prefix: bytes) -> int:
    a = int.from_bytes(prefix, 'little')
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed."""
    if len(seed) != 32:
        raise ValueError('Ed25519 private seed must be 32 bytes')
    h = hashlib.sha512(seed).digest()
    a = _clamp(h[:32])
    return _point_encode(_scalar_mult(a, _B))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Produce a 64-byte RFC 8032 Ed25519 signature over `message`."""
    if len(seed) != 32:
        raise ValueError('Ed25519 private seed must be 32 bytes')
    h = hashlib.sha512(seed).digest()
    a = _clamp(h[:32])
    pub = _point_encode(_scalar_mult(a, _B))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), 'little') % _L
    r_enc = _point_encode(_scalar_mult(r, _B))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), 'little') % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, 'little')


def _is_valid_ed25519_pubkey(public_key: bytes) -> bool:
    """True iff `public_key` is a valid canonical, non-small-order Ed25519 curve point."""
    if len(public_key) != 32:
        return False
    a_pt = _point_decode(public_key)
    if a_pt is None:
        return False
    return not _point_equal(_scalar_mult(8, a_pt), _NEUTRAL)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature. Rejects non-canonical S >= L and small-order keys."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_pt = _point_decode(public_key)
    r_pt = _point_decode(signature[:32])
    if a_pt is None or r_pt is None:
        return False
    if _point_equal(_scalar_mult(8, a_pt), _NEUTRAL):
        return False
    s = int.from_bytes(signature[32:], 'little')
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), 'little') % _L
    lhs = _scalar_mult(s, _B)
    rhs = _point_add(r_pt, _scalar_mult(k, a_pt))
    return _point_equal(lhs, rhs)


# ---- Key serialization & release manifest signing -----------------------------------------------

PRIV_PREFIX = 'w1700k-ed25519-priv-v1'
PUB_PREFIX = 'w1700k-ed25519-pub-v1'
SIG_DOMAIN = 'w1700k-release-v1'
SIG_FORMAT = 1
SIG_FILENAME = 'manifest.sig'
BUNDLE_MEMBER_LIMIT = 64 << 20


class SignatureError(ValueError):
    """A signing key, signature file, or artifact verification failed."""


def key_fingerprint(public_key: bytes) -> str:
    if len(public_key) != 32:
        raise SignatureError('Ed25519 public key must be 32 bytes')
    return 'SHA256:' + base64.b64encode(hashlib.sha256(public_key).digest()).decode('ascii').rstrip('=')


def generate_keypair() -> tuple[bytes, bytes]:
    seed = secrets.token_bytes(32)
    return seed, ed25519_public_key(seed)


def format_private_key(seed: bytes) -> str:
    if len(seed) != 32:
        raise SignatureError('private seed must be 32 bytes')
    return f'{PRIV_PREFIX} {base64.b64encode(seed).decode("ascii")}\n'


def format_public_key(public_key: bytes) -> str:
    if len(public_key) != 32:
        raise SignatureError('public key must be 32 bytes')
    return f'{PUB_PREFIX} {base64.b64encode(public_key).decode("ascii")}\n'


def save_keypair(prefix: Path, overwrite: bool = False) -> tuple[Path, Path, str]:
    prefix = Path(prefix)
    priv_path = Path(f'{prefix}.key')
    pub_path = Path(f'{prefix}.pub')
    if not overwrite:
        for p in (priv_path, pub_path):
            if p.exists():
                raise SignatureError(f'{p} already exists (pass --force to overwrite)')
    seed, pub = generate_keypair()
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, format_private_key(seed).encode('ascii'))
    finally:
        os.close(fd)
    if os.name == 'posix':
        os.chmod(priv_path, 0o600)
    pub_path.write_text(format_public_key(pub), encoding='utf-8', newline='\n')
    return priv_path, pub_path, key_fingerprint(pub)


def load_private_key(source: Path | str) -> bytes:
    path = Path(source)
    if not path.is_file():
        raise SignatureError(f'private key file not found: {path}')
    text = path.read_text(encoding='utf-8').strip()
    parts = text.split()
    if len(parts) < 2 or parts[0] != PRIV_PREFIX:
        raise SignatureError(f'{path}: expected "{PRIV_PREFIX} <base64>"')
    try:
        seed = base64.b64decode(parts[1], validate=True)
    except Exception as exc:
        raise SignatureError(f'{path}: invalid base64 private key: {exc}') from None
    if len(seed) != 32:
        raise SignatureError(f'{path}: private seed must be 32 bytes (got {len(seed)})')
    return seed


def _parse_openssh_ed25519_pub(b64_blob: str) -> bytes:
    blob = base64.b64decode(b64_blob, validate=True)
    if len(blob) < 4:
        raise SignatureError('truncated OpenSSH public key')
    klen, = struct.unpack_from('>I', blob, 0)
    off = 4 + klen
    if blob[4:off] != b'ssh-ed25519' or len(blob) < off + 4:
        raise SignatureError('OpenSSH public key is not ssh-ed25519')
    plen, = struct.unpack_from('>I', blob, off)
    pub = blob[off + 4:off + 4 + plen]
    if len(pub) != 32 or off + 4 + plen != len(blob):
        raise SignatureError('malformed OpenSSH ssh-ed25519 public key')
    return pub


def parse_public_key_text(text: str, label: str = '<key>') -> bytes:
    line = text.strip()
    if not line:
        raise SignatureError(f'{label}: empty public key')
    parts = line.split()
    pub: bytes | None = None
    if parts[0] == PUB_PREFIX and len(parts) >= 2:
        try:
            pub = base64.b64decode(parts[1], validate=True)
        except Exception as exc:
            raise SignatureError(f'{label}: invalid base64 public key: {exc}') from None
        if len(pub) != 32:
            raise SignatureError(f'{label}: public key must be 32 bytes')
    elif parts[0] == 'ssh-ed25519' and len(parts) >= 2:
        try:
            pub = _parse_openssh_ed25519_pub(parts[1])
        except SignatureError:
            raise
        except Exception as exc:
            raise SignatureError(f'{label}: invalid OpenSSH Ed25519 key: {exc}') from None
    elif len(parts) == 1 and len(parts[0]) == 64:
        try:
            pub = bytes.fromhex(parts[0])
        except ValueError:
            pub = None
    if pub is None:
        raise SignatureError(f'{label}: unsupported public key format (expected {PUB_PREFIX} or ssh-ed25519)')
    if not _is_valid_ed25519_pubkey(pub):
        raise SignatureError(f'{label}: invalid or small-order Ed25519 public key')
    return pub


def load_public_key(source: Path | str) -> bytes:
    """Load an Ed25519 public key from a file path or inline key string."""
    s = str(source).strip()
    if s.startswith((f'{PUB_PREFIX} ', 'ssh-ed25519 ')):
        return parse_public_key_text(s, '<inline>')
    path = Path(source).expanduser()
    if path.is_file():
        return parse_public_key_text(path.read_text(encoding='utf-8'), str(path))
    if len(s) == 64:
        try:
            bytes.fromhex(s)
        except ValueError:
            pass
        else:
            return parse_public_key_text(s, '<inline>')
    raise SignatureError(f'public key file not found: {path}')


def _canonical_message(manifest: dict) -> bytes:
    payload = json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')
    return (SIG_DOMAIN + '\n').encode('ascii') + payload


def _file_digest(path: Path) -> dict:
    h = hashlib.sha256()
    size = 0
    with path.open('rb') as stream:
        while True:
            chunk = stream.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return {'sha256': h.hexdigest(), 'bytes': size}


def _is_update_bundle(path: Path) -> bool:
    if path.suffix != '.tar' or not path.is_file():
        return False
    try:
        with tarfile.open(path, mode='r:') as archive:
            names = set(archive.getnames())
            return {'manifest.json', 'w1700k-loader-b.itb', 'rootfs.squashfs'} <= names
    except (OSError, tarfile.TarError):
        return False


def _bundle_manifest(path: Path) -> tuple[dict, dict[str, bytes]]:
    """Build deterministic signing manifest for a `w1700k-update.tar` bundle."""
    try:
        with tarfile.open(path, mode='r:') as archive:
            members: dict[str, tarfile.TarInfo] = {}
            for m in archive.getmembers():
                if m.name in members:
                    raise SignatureError(f'{path}: duplicate archive member {m.name!r}')
                members[m.name] = m
            required = {'manifest.json', 'w1700k-loader-b.itb', 'rootfs.squashfs'}
            allowed = required | {SIG_FILENAME}
            if not (required <= set(members) <= allowed) or not all(m.isfile() for m in members.values()):
                raise SignatureError(f'{path}: unexpected archive members {sorted(members)}')
            if any(m.size < 0 or m.size > BUNDLE_MEMBER_LIMIT for m in members.values()):
                raise SignatureError(f'{path}: archive member exceeds {BUNDLE_MEMBER_LIMIT} byte limit')
            blobs = {name: archive.extractfile(m).read() for name, m in members.items()}
    except SignatureError:
        raise
    except (OSError, tarfile.TarError) as exc:
        raise SignatureError(f'{path}: cannot read update archive: {exc}') from None

    try:
        inner = json.loads(blobs['manifest.json'])
        listed = inner['files']
        for name in ('w1700k-loader-b.itb', 'rootfs.squashfs'):
            raw = blobs[name]
            if hashlib.sha256(raw).hexdigest() != listed[name]['sha256'] or len(raw) != listed[name]['bytes']:
                raise SignatureError(f'{path}: {name} does not match inner manifest.json')
    except SignatureError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise SignatureError(f'{path}: malformed manifest.json ({exc!r})') from None

    manifest = {
        'kind': 'bundle',
        'bundle_format': inner.get('format'),
        'partitions': inner.get('partitions'),
        'files': {
            name: {'sha256': hashlib.sha256(blobs[name]).hexdigest(), 'bytes': len(blobs[name])}
            for name in ('manifest.json', 'w1700k-loader-b.itb', 'rootfs.squashfs')
        },
    }
    return manifest, blobs


def create_signature_document(seed: bytes, manifest: dict) -> dict:
    pub = ed25519_public_key(seed)
    sig = ed25519_sign(seed, _canonical_message(manifest))
    return {
        'format': SIG_FORMAT,
        'algorithm': 'ed25519',
        'domain': SIG_DOMAIN,
        'public_key_sha256': hashlib.sha256(pub).hexdigest(),
        'manifest': manifest,
        'signature': base64.b64encode(sig).decode('ascii'),
    }


def sign_artifacts(seed: bytes, artifacts: list[Path], out_path: Path | None = None,
                   embed: bool = False) -> tuple[Path, dict]:
    """Sign either a `w1700k-update.tar` bundle or one/more release files (e.g. `rootfs.squashfs`)."""
    if not artifacts:
        raise SignatureError('no artifacts specified to sign')
    resolved = [Path(p) for p in artifacts]
    for p in resolved:
        if not p.is_file():
            raise SignatureError(f'artifact not found: {p}')

    if len(resolved) == 1 and _is_update_bundle(resolved[0]):
        bundle_path = resolved[0]
        manifest, blobs = _bundle_manifest(bundle_path)
        doc = create_signature_document(seed, manifest)
        sig_bytes = (json.dumps(doc, sort_keys=True, indent=2) + '\n').encode('utf-8')
        if embed:
            ordered = [
                ('manifest.json', blobs['manifest.json']),
                (SIG_FILENAME, sig_bytes),
                ('w1700k-loader-b.itb', blobs['w1700k-loader-b.itb']),
                ('rootfs.squashfs', blobs['rootfs.squashfs']),
            ]
            tmp_path = bundle_path.with_name(bundle_path.name + '.signing.tmp')
            try:
                with tarfile.open(tmp_path, mode='w', format=tarfile.USTAR_FORMAT) as archive:
                    for name, data in ordered:
                        info = tarfile.TarInfo(name)
                        info.size = len(data)
                        info.mode = 0o644
                        archive.addfile(info, io.BytesIO(data))
                tmp_path.replace(bundle_path)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
            return bundle_path, doc
        dst = Path(out_path) if out_path else Path(f'{bundle_path}.sig')
        dst.write_bytes(sig_bytes)
        return dst, doc

    if embed:
        raise SignatureError('--embed applies only when signing a single w1700k-update.tar bundle')

    files = {}
    for p in resolved:
        if p.name in files:
            raise SignatureError(f'duplicate artifact basename: {p.name}')
        files[p.name] = _file_digest(p)
    manifest = {'kind': 'files', 'files': files}
    doc = create_signature_document(seed, manifest)
    sig_bytes = (json.dumps(doc, sort_keys=True, indent=2) + '\n').encode('utf-8')
    dst = Path(out_path) if out_path else (resolved[0].parent / SIG_FILENAME)
    dst.write_bytes(sig_bytes)
    return dst, doc


def _parse_sig_doc(raw: bytes, label: str) -> tuple[dict, bytes]:
    try:
        doc = json.loads(raw.decode('utf-8'))
    except Exception as exc:
        raise SignatureError(f'{label}: invalid JSON signature document: {exc}') from None
    if not isinstance(doc, dict):
        raise SignatureError(f'{label}: signature document must be a JSON object')
    if doc.get('format') != SIG_FORMAT or doc.get('algorithm') != 'ed25519' or doc.get('domain') != SIG_DOMAIN:
        raise SignatureError(f'{label}: unsupported signature format/algorithm/domain')
    manifest = doc.get('manifest')
    sig_b64 = doc.get('signature')
    if not isinstance(manifest, dict) or not isinstance(sig_b64, str):
        raise SignatureError(f'{label}: missing manifest or signature field')
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        raise SignatureError(f'{label}: invalid base64 signature: {exc}') from None
    if len(sig) != 64:
        raise SignatureError(f'{label}: Ed25519 signature must be 64 bytes')
    return doc, sig


def _verify_sig_crypto(pub: bytes, doc: dict, sig: bytes, label: str) -> None:
    expected_fp = doc.get('public_key_sha256')
    actual_fp = hashlib.sha256(pub).hexdigest()
    if expected_fp is not None and expected_fp != actual_fp:
        raise SignatureError(f'{label}: public key mismatch (expected {expected_fp[:16]}..., got {actual_fp[:16]}...)')
    if not ed25519_verify(pub, _canonical_message(doc['manifest']), sig):
        raise SignatureError(f'{label}: Ed25519 signature verification failed')


def verify_bundle(bundle_path: Path, pub: bytes, sig_path: Path | None = None) -> dict:
    """Verify Ed25519 signature and every SHA-256 entry for a `w1700k-update.tar` bundle."""
    bundle_path = Path(bundle_path)
    if not bundle_path.is_file():
        raise SignatureError(f'bundle not found: {bundle_path}')
    actual_manifest, blobs = _bundle_manifest(bundle_path)

    sig_raw: bytes | None = None
    sig_label = ''
    if sig_path is not None:
        sp = Path(sig_path)
        if not sp.is_file():
            raise SignatureError(f'signature file not found: {sp}')
        sig_raw = sp.read_bytes()
        sig_label = str(sp)
    elif SIG_FILENAME in blobs:
        sig_raw = blobs[SIG_FILENAME]
        sig_label = f'{bundle_path}:{SIG_FILENAME}'
    else:
        for cand in (Path(f'{bundle_path}.sig'), bundle_path.parent / SIG_FILENAME):
            if cand.is_file():
                sig_raw = cand.read_bytes()
                sig_label = str(cand)
                break
    if sig_raw is None:
        raise SignatureError(f'{bundle_path}: no signature found (checked embedded {SIG_FILENAME}, '
                             f'{bundle_path.name}.sig, and {SIG_FILENAME})')

    doc, sig = _parse_sig_doc(sig_raw, sig_label)
    _verify_sig_crypto(pub, doc, sig, sig_label)

    signed_manifest = doc['manifest']
    if signed_manifest.get('kind') == 'bundle':
        if signed_manifest != actual_manifest:
            raise SignatureError(f'{bundle_path}: bundle contents do not match signed manifest')
    elif signed_manifest.get('kind') == 'files':
        entry = (signed_manifest.get('files') or {}).get(bundle_path.name)
        if not isinstance(entry, dict) or _file_digest(bundle_path) != entry:
            raise SignatureError(f'{bundle_path}: archive digest does not match signed manifest')
    else:
        raise SignatureError(f'{sig_label}: unrecognized manifest kind {signed_manifest.get("kind")!r}')
    return doc


def verify_files(paths: list[Path], pub: bytes, sig_path: Path | None = None) -> dict:
    """Verify Ed25519 signature and SHA-256 digests for standalone release file(s)."""
    resolved = [Path(p) for p in paths]
    if not resolved:
        raise SignatureError('no files specified to verify')
    for p in resolved:
        if not p.is_file():
            raise SignatureError(f'artifact not found: {p}')

    sig_file: Path | None = Path(sig_path) if sig_path is not None else None
    if sig_file is not None:
        if not sig_file.is_file():
            raise SignatureError(f'signature file not found: {sig_file}')
    else:
        candidates = []
        if len(resolved) == 1:
            candidates.append(Path(f'{resolved[0]}.sig'))
        candidates.append(resolved[0].parent / SIG_FILENAME)
        for cand in candidates:
            if cand.is_file():
                sig_file = cand
                break
        if sig_file is None:
            raise SignatureError(f'no signature file found for {resolved[0].name} '
                                 f'(expected {resolved[0].name}.sig or {SIG_FILENAME})')

    doc, sig = _parse_sig_doc(sig_file.read_bytes(), str(sig_file))
    _verify_sig_crypto(pub, doc, sig, str(sig_file))

    signed_files = doc['manifest'].get('files')
    if not isinstance(signed_files, dict):
        raise SignatureError(f'{sig_file}: manifest has no files map')
    for p in resolved:
        entry = signed_files.get(p.name)
        if not isinstance(entry, dict):
            raise SignatureError(f'{sig_file}: {p.name} is not covered by signed manifest')
        actual = _file_digest(p)
        if actual['sha256'] != entry.get('sha256') or actual['bytes'] != entry.get('bytes'):
            raise SignatureError(f'{p}: SHA-256 mismatch against signed manifest '
                                 f'(got {actual["sha256"][:16]}..., expected {str(entry.get("sha256"))[:16]}...)')
    return doc


def verify_artifact(artifact: Path, key_source: Path | str, sig_path: Path | None = None) -> dict:
    """Verify a release bundle (`w1700k-update.tar`) or standalone file (`rootfs.squashfs`)."""
    pub = load_public_key(key_source)
    p = Path(artifact)
    if _is_update_bundle(p):
        return verify_bundle(p, pub, sig_path=sig_path)
    return verify_files([p], pub, sig_path=sig_path)


# ---- CLI ----------------------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_gen = sub.add_parser('keygen', help='generate a new Ed25519 signing keypair (.key + .pub)')
    p_gen.add_argument('--out', required=True, type=Path, help='output path prefix (writes <out>.key and <out>.pub)')
    p_gen.add_argument('--force', action='store_true', help='overwrite existing key files')

    p_sign = sub.add_parser('sign', help='sign a w1700k-update.tar bundle or release image file(s)')
    p_sign.add_argument('--key', required=True, type=Path, help='Ed25519 private signing key (.key)')
    p_sign.add_argument('--out', type=Path, help='output signature file path (default: <bundle>.sig or manifest.sig)')
    p_sign.add_argument('--embed', action='store_true',
                        help='embed manifest.sig inside a w1700k-update.tar bundle')
    p_sign.add_argument('artifacts', nargs='+', type=Path, help='artifact file(s) to sign')

    p_ver = sub.add_parser('verify', help='verify a signed w1700k-update.tar bundle or release image file(s)')
    p_ver.add_argument('--key', required=True, help='Ed25519 public key file (.pub) or inline key string')
    p_ver.add_argument('--sig', type=Path, help='explicit signature file path (optional)')
    p_ver.add_argument('artifacts', nargs='+', type=Path, help='artifact file(s) to verify')

    args = parser.parse_args(argv)
    try:
        if args.cmd == 'keygen':
            priv, pub, fp = save_keypair(args.out, overwrite=args.force)
            print(f'generated Ed25519 keypair:\n  private: {priv} (0600)\n  public:  {pub}\n  fingerprint: {fp}')
            return 0
        if args.cmd == 'sign':
            seed = load_private_key(args.key)
            dst, doc = sign_artifacts(seed, args.artifacts, out_path=args.out, embed=args.embed)
            fp = key_fingerprint(ed25519_public_key(seed))
            print(f'signed {len(doc["manifest"]["files"])} file(s) -> {dst} ({fp})')
            return 0
        if args.cmd == 'verify':
            pub = load_public_key(args.key)
            if len(args.artifacts) == 1 and _is_update_bundle(args.artifacts[0]):
                doc = verify_bundle(args.artifacts[0], pub, sig_path=args.sig)
            else:
                doc = verify_files(args.artifacts, pub, sig_path=args.sig)
            print(f'VERIFIED OK ({len(doc["manifest"]["files"])} file(s), key {key_fingerprint(pub)})')
            return 0
    except SignatureError as exc:
        print(f'release_sign: {exc}', file=sys.stderr)
        return 1
    return 2


if __name__ == '__main__':
    sys.exit(main())
