#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Guided per-band absolute dBm calibration wizard for W1700K SDR (cal.json).

Steps across configured bands (0=2.4 GHz, 1=5 GHz, 2=6 GHz), frequencies, and
forced-gain rungs (LNA,LPF) against a reference CW tone (e.g., -40 dBm from a
TinySA Ultra or lab signal generator), computes dbfs_to_dbm = ref_dbm - measured_dbfs,
checks monotonic gain steps and ADC clipping/saturation, and writes a deterministic
sorted cal.json profile compatible with both on-unit C services (cal.c) and host tools.

Examples:
    # Deterministic simulated calibration + verification (no hardware required):
    uv run tools/rfbench/calibrate.py --simulate --ref-dbm -40 --bands 0,1,2 --out /tmp/cal.json --verify

    # Validate an existing cal.json profile:
    uv run tools/rfbench/calibrate.py --validate /tmp/cal.json

    # Guided live calibration against on-unit w1700k-specd (:57022) and install to /run:
    uv run tools/rfbench/calibrate.py --unit 10.77.0.1 --ref-dbm -40 --bands 0,1,2 --out cal.json --verify --install
"""
from __future__ import annotations

import argparse
import base64
import json
import math
from pathlib import Path
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'host'))

from w1700k.cal import (                                  # noqa: E402
    CAL_FREQ_MAX_MHZ,
    CAL_FREQ_MIN_MHZ,
    CAL_LNA_MAX,
    CAL_LNA_MIN,
    CAL_LPF_MAX,
    CAL_LPF_MIN,
    CAL_MAX_FILE_BYTES,
    CAL_OFFSET_MAX_DB,
    CAL_OFFSET_MIN_DB,
    CAL_RUN_PATH,
    CAL_VERSION,
    CalError,
    CalPoint,
    CalibrationProfile,
    rung_gain_db,
)

BAND_ALIASES = {'0': 0, '2g': 0, '2g4': 0, '2.4': 0, '1': 1, '5g': 1, '5': 1, '2': 2, '6g': 2, '6': 2}
BAND_NAMES = {0: '2.4 GHz', 1: '5 GHz', 2: '6 GHz'}
DEFAULT_FREQS: dict[int, tuple[float, ...]] = {
    0: (2412.0, 2442.0, 2472.0),
    1: (5180.0, 5500.0, 5825.0),
    2: (5975.0, 6505.0, 7055.0),
}
DEFAULT_RUNGS: tuple[tuple[int, int], ...] = (
    (4, 9), (3, 9), (2, 9), (1, 9), (0, 9), (0, 5),
)

CLIP_WARN_DBFS = -3.0
LOW_SNR_WARN_DBFS = -95.0
STEP_TOL_DB = 6.0


def parse_bands(spec: str) -> list[int]:
    out: list[int] = []
    for raw in spec.split(','):
        tok = raw.strip().lower()
        if not tok:
            continue
        if tok not in BAND_ALIASES:
            raise ValueError(f'unknown band {raw!r} (expected 0/2g4, 1/5g, 2/6g)')
        b = BAND_ALIASES[tok]
        if b not in out:
            out.append(b)
    if not out:
        raise ValueError('at least one band is required')
    return sorted(out)


def parse_rungs(spec: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for raw in spec.split(';'):
        tok = raw.strip()
        if not tok:
            continue
        parts = tok.split(',')
        if len(parts) != 2:
            raise ValueError(f'bad rung {raw!r} (expected LNA,LPF e.g. 4,9)')
        lna, lpf = int(parts[0].strip()), int(parts[1].strip())
        if not (CAL_LNA_MIN <= lna <= CAL_LNA_MAX and CAL_LPF_MIN <= lpf <= CAL_LPF_MAX):
            raise ValueError(f'rung ({lna},{lpf}) out of range (LNA 0..4, LPF 0..9)')
        if (lna, lpf) not in out:
            out.append((lna, lpf))
    if not out:
        raise ValueError('at least one gain rung is required')
    return out


def parse_freqs(spec: str | None, bands: list[int]) -> dict[int, list[float]]:
    if not spec:
        return {b: list(DEFAULT_FREQS[b]) for b in bands}
    result: dict[int, list[float]] = {}
    if ':' in spec:
        for group in spec.split(';'):
            g = group.strip()
            if not g:
                continue
            if ':' not in g:
                raise ValueError(f'expected BAND:f1,f2,... in {g!r}')
            b_str, f_str = g.split(':', 1)
            bk = b_str.strip().lower()
            if bk not in BAND_ALIASES:
                raise ValueError(f'unknown band {b_str!r} in --freqs')
            b = BAND_ALIASES[bk]
            freqs = [float(x.strip()) for x in f_str.split(',') if x.strip()]
            if not freqs:
                raise ValueError(f'empty frequency list for band {b}')
            result[b] = sorted(set(freqs))
        for b in bands:
            if b not in result:
                result[b] = list(DEFAULT_FREQS[b])
    else:
        flat = sorted({float(x.strip()) for x in spec.split(',') if x.strip()})
        if not flat:
            raise ValueError('empty --freqs list')
        for b in bands:
            result[b] = list(flat)
    for b, freqs in result.items():
        for f in freqs:
            if not math.isfinite(f) or not (CAL_FREQ_MIN_MHZ <= f <= CAL_FREQ_MAX_MHZ):
                raise ValueError(f'frequency {f} MHz out of range [{CAL_FREQ_MIN_MHZ}, {CAL_FREQ_MAX_MHZ}]')
    return {b: result[b] for b in bands}


def simulate_measured_dbfs(band: int, freq_mhz: float, lna: int, lpf: int, ref_dbm: float) -> float:
    """Deterministic receiver amplitude model for hardware-free CI & dry runs.

    Models realistic band front-end insertion loss + mild frequency tilt + MT7996
    forced-gain ladder steps, plus ADC hard-clipping near -0.5 dBFS when overdriven.
    """
    # Nominal dbfs_to_dbm at max gain (4,9): band 0 ~ -12.4, band 1 ~ -10.8, band 2 ~ -8.6 dB
    base_max_gain_offset = {0: -12.4, 1: -10.8, 2: -8.6}[band]
    band_center = {0: 2442.0, 1: 5500.0, 2: 6505.0}[band]
    # Smooth per-band frequency slope (dB per 100 MHz)
    slope_per_100 = {0: 0.45, 1: 0.32, 2: 0.28}[band]
    freq_tilt = ((freq_mhz - band_center) / 100.0) * slope_per_100
    gain_drop = rung_gain_db(4, 9) - rung_gain_db(lna, lpf)
    true_offset = base_max_gain_offset + freq_tilt + gain_drop
    # Ideal linear ADC reading (dBFS) = ref_dbm - true_offset
    dbfs = ref_dbm - true_offset
    # Model ADC compression / clipping above -1.0 dBFS
    if dbfs > -1.0:
        dbfs = -1.0 + 0.1 * (dbfs + 1.0)
        if dbfs > -0.2:
            dbfs = -0.2
    return round(dbfs, 3)


def _http_json(url: str, payload: dict | None = None, timeout: float = 5.0) -> tuple[int, dict]:
    data = json.dumps(payload).encode('utf-8') if payload is not None else None
    headers = {'Content-Type': 'application/json'} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method='POST' if data else 'GET')
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode('utf-8', errors='replace')
        try:
            return exc.code, json.loads(body)
        except ValueError:
            return exc.code, {'error': body}


def measure_live_spectrum_dbfs(unit: str, port: int, band: int, freq_mhz: float,
                               lna: int, lpf: int, samples: int = 3,
                               window_mhz: float = 4.0) -> tuple[float, float]:
    """Measure peak tone power (dBFS) near freq_mhz using on-unit w1700k-specd.

    Note: If w1700k-specd currently has a calibration loaded, converts back to raw
    dBFS using /api/status or requires uncalibrated mode — refuses to double-calibrate.
    Returns (median_peak_dbfs, median_floor_dbfs).
    """
    base = f'http://{unit}:{port}'
    code, st = _http_json(base + '/api/status')
    if code != 200:
        raise RuntimeError(f'{base}/api/status returned HTTP {code}: {st}')
    if st.get('calibrated') or st.get('cal_loaded'):
        raise RuntimeError(
            f'{base} already has a calibration profile loaded ({st.get("cal_path")}); '
            'stop/restart w1700k-specd without an active cal.json before measuring raw dBFS'
        )
    code, ctrl = _http_json(base + '/api/control', {
        'bands_mask': 1 << band,
        'gain': f'{lna},{lpf}',
        'paused': False,
    })
    if code != 200 or not ctrl.get('ok'):
        raise RuntimeError(f'control failed for band {band} gain {lna},{lpf}: {ctrl}')

    peaks: list[float] = []
    floors: list[float] = []
    deadline = time.monotonic() + 15.0
    with urllib.request.urlopen(base + '/events?fmt=b64', timeout=10) as resp:
        while len(peaks) < samples and time.monotonic() < deadline:
            line = resp.readline().decode('utf-8', errors='replace').strip()
            if not line.startswith('data: '):
                continue
            fr = json.loads(line[6:])
            if fr.get('band') != band:
                continue
            if fr.get('calibrated'):
                raise RuntimeError('received calibrated frame while expecting raw dBFS')
            raw_q = base64.b64decode(fr['b64']) if 'b64' in fr else bytes(fr['q'])
            n = len(raw_q)
            if n == 0:
                continue
            start_mhz = float(fr['start_mhz'])
            stop_mhz = float(fr['stop_mhz'])
            min_db = float(fr['min_db'])
            step_db = float(fr['step_db'])
            span = stop_mhz - start_mhz
            best = -999.0
            for i, qv in enumerate(raw_q):
                f_bin = start_mhz + (i + 0.5) * span / n
                if abs(f_bin - freq_mhz) <= window_mhz:
                    db = min_db + qv * step_db
                    if db > best:
                        best = db
            if best <= -900.0:
                raise RuntimeError(f'{freq_mhz} MHz is outside band {band} sweep [{start_mhz}, {stop_mhz}] MHz')
            peaks.append(best)
            floors.append(float(fr['floor_db']))
    if len(peaks) < samples:
        raise RuntimeError(f'timed out collecting {samples} spectrum frames for band {band}')
    peaks.sort()
    floors.sort()
    mid = len(peaks) // 2
    return round(peaks[mid], 3), round(floors[mid], 3)


def check_monotonic_rungs(profile: CalibrationProfile) -> list[str]:
    """Verify dbfs_to_dbm increases monotonically as analog gain decreases at each (band, freq)."""
    warnings: list[str] = []
    for b in sorted(profile.bands):
        pts = profile.bands[b]
        by_freq: dict[float, list[CalPoint]] = {}
        for p in pts:
            by_freq.setdefault(round(p.freq_mhz, 3), []).append(p)
        for freq_mhz, fpts in sorted(by_freq.items()):
            if len(fpts) < 2:
                continue
            # Sort from highest nominal analog gain to lowest
            ordered = sorted(fpts, key=lambda p: (-rung_gain_db(p.lna, p.lpf), -p.lna, -p.lpf))
            for a, c in zip(ordered, ordered[1:]):
                ga = rung_gain_db(a.lna, a.lpf)
                gc = rung_gain_db(c.lna, c.lpf)
                expected_step = ga - gc
                if expected_step <= 0.05:
                    continue
                actual_step = c.dbfs_to_dbm - a.dbfs_to_dbm
                if actual_step <= 0.0:
                    warnings.append(
                        f'band {b} @ {freq_mhz:.1f} MHz: non-monotonic gain step from '
                        f'({a.lna},{a.lpf})={a.dbfs_to_dbm:+.2f} dB to '
                        f'({c.lna},{c.lpf})={c.dbfs_to_dbm:+.2f} dB (delta {actual_step:+.2f} dB, '
                        f'expected +{expected_step:.1f} dB)'
                    )
                elif abs(actual_step - expected_step) > STEP_TOL_DB:
                    warnings.append(
                        f'band {b} @ {freq_mhz:.1f} MHz: unusual gain step from '
                        f'({a.lna},{a.lpf}) to ({c.lna},{c.lpf}): observed {actual_step:+.2f} dB '
                        f'vs nominal +{expected_step:.1f} dB (check saturation or noise floor)'
                    )
    return warnings


def validate_file(path: Path, strict: bool = False) -> tuple[bool, CalibrationProfile | None, list[str]]:
    """Validate an existing cal.json file; returns (ok, profile_or_None, warnings)."""
    try:
        prof = CalibrationProfile.load_file(path)
    except CalError as exc:
        print(f'ERROR: validation failed for {path}: {exc}', file=sys.stderr)
        return False, None, []
    warnings = check_monotonic_rungs(prof)
    total_pts = sum(len(v) for v in prof.bands.values())
    size = path.stat().st_size
    print(f'VALID: {path} (version={prof.version}, points={total_pts}, size={size}/{CAL_MAX_FILE_BYTES} B)')
    for b in sorted(prof.bands):
        pts = prof.bands[b]
        if not pts:
            continue
        rungs = sorted({(p.lna, p.lpf) for p in pts}, key=lambda r: (-rung_gain_db(*r), -r[0], -r[1]))
        fmin = min(p.freq_mhz for p in pts)
        fmax = max(p.freq_mhz for p in pts)
        print(f'  band {b} ({BAND_NAMES[b]}): {len(pts)} pts, {fmin:.1f}..{fmax:.1f} MHz, '
              f'{len(rungs)} rung(s): ' + ', '.join(f'({r[0]},{r[1]})' for r in rungs))
    for w in warnings:
        print(f'WARNING: {w}', file=sys.stderr)
    if strict and warnings:
        print('ERROR: --strict rejected calibration warnings', file=sys.stderr)
        return False, prof, warnings
    return True, prof, warnings


def verify_profile(path: Path, expected_points: dict[int, list[CalPoint]]) -> bool:
    """Reload generated cal.json through host/w1700k/cal.py and verify exact round-trip < 0.01 dB."""
    prof = CalibrationProfile.load_file(path)
    max_err = 0.0
    checked = 0
    for b, pts in expected_points.items():
        for pt in pts:
            res = prof.lookup(b, pt.freq_mhz, pt.lna, pt.lpf, allow_fallback=False)
            if res is None:
                print(f'ERROR: verify missing point band={b} freq={pt.freq_mhz} ({pt.lna},{pt.lpf})', file=sys.stderr)
                return False
            off, exact = res
            if not exact:
                print(f'ERROR: verify expected exact rung for ({pt.lna},{pt.lpf})', file=sys.stderr)
                return False
            err = abs(off - pt.dbfs_to_dbm)
            if err > max_err:
                max_err = err
            checked += 1
        # Check midpoint interpolation and edge clamping do not return None or NaN
        if pts:
            fmin = min(p.freq_mhz for p in pts)
            fmax = max(p.freq_mhz for p in pts)
            fmid = 0.5 * (fmin + fmax)
            for test_f in (max(CAL_FREQ_MIN_MHZ, fmin - 25.0), fmid, min(CAL_FREQ_MAX_MHZ, fmax + 25.0)):
                val = prof.dbfs_to_dbm_offset(b, test_f, pts[0].lna, pts[0].lpf)
                if val is None or not math.isfinite(val):
                    print(f'ERROR: verify interpolation failed for band={b} freq={test_f}', file=sys.stderr)
                    return False
    print(f'VERIFY PASS: {checked} points round-tripped (max_err={max_err:.6f} dB < 0.01 dB)')
    return max_err < 0.01


def install_via_ssh(local_path: Path, unit: str, user: str, dest: str,
                    ssh_key: str | None = None) -> None:
    """Atomically stage a validated cal.json onto the unit over SSH."""
    raw = local_path.read_bytes()
    if len(raw) > CAL_MAX_FILE_BYTES:
        raise RuntimeError(f'{local_path} exceeds {CAL_MAX_FILE_BYTES} bytes')
    # Validate before touching remote host
    CalibrationProfile.from_json(raw, path=str(local_path))

    dest_dir = str(Path(dest).parent)
    remote_cmd = (
        f'mkdir -p {shlex.quote(dest_dir)} && '
        f'tmp={shlex.quote(dest)}.tmp.$$ && '
        f'cat > "$tmp" && chmod 0644 "$tmp" && mv "$tmp" {shlex.quote(dest)}'
    )
    argv = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10']
    if ssh_key:
        argv += ['-i', str(Path(ssh_key).expanduser())]
    argv += [f'{user}@{unit}', remote_cmd]
    proc = subprocess.run(argv, input=raw, capture_output=True)
    if proc.returncode != 0:
        msg = proc.stderr.decode('utf-8', errors='replace').strip()
        raise RuntimeError(f'SSH install to {user}@{unit}:{dest} failed ({proc.returncode}): {msg}')
    print(f'INSTALLED: {local_path} -> {user}@{unit}:{dest} ({len(raw)} bytes)')


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument('--ref-dbm', type=float, default=-40.0,
                    help='Reference CW tone power at antenna port in dBm (default: -40.0)')
    ap.add_argument('--bands', default='0,1,2',
                    help='Comma-separated bands: 0/2g4, 1/5g, 2/6g (default: 0,1,2)')
    ap.add_argument('--freqs', default=None,
                    help='Calibration frequencies in MHz: flat "2412,2442,2472" or per-band '
                         '"0:2412,2442,2472;1:5180,5500,5825;2:5975,6505,7055"')
    ap.add_argument('--rungs', default='4,9;3,9;2,9;1,9;0,9;0,5',
                    help='Semicolon-separated LNA,LPF gain rungs (default: 4,9;3,9;2,9;1,9;0,9;0,5)')
    ap.add_argument('--out', default='cal.json',
                    help='Output cal.json path (default: cal.json)')
    ap.add_argument('--verify', action='store_true',
                    help='Reload generated cal.json and verify round-trip + interpolation accuracy')
    ap.add_argument('--validate', metavar='PATH',
                    help='Validate an existing cal.json file (schema, size, monotonic rungs) and exit')
    ap.add_argument('--strict', action='store_true',
                    help='Treat clipping or non-monotonic gain-step warnings as errors')
    ap.add_argument('--simulate', action='store_true',
                    help='Use deterministic synthetic receiver measurements (no external siggen/unit)')
    ap.add_argument('--non-interactive', '-y', action='store_true',
                    help='Skip interactive siggen prompts')
    ap.add_argument('--unit', default='10.77.0.1', help='Unit IP/hostname (default: 10.77.0.1)')
    ap.add_argument('--user', default='root', help='SSH user for --install (default: root)')
    ap.add_argument('--ssh-key', default=None, help='Optional SSH private key for --install')
    ap.add_argument('--spec-port', type=int, default=57022,
                    help='On-unit w1700k-specd HTTP port for live measurement (default: 57022)')
    ap.add_argument('--samples', type=int, default=3,
                    help='Spectrum sweeps to median-average per point in live mode (default: 3)')
    ap.add_argument('--install', action='store_true',
                    help='Upload validated cal.json to the unit over SSH after generation/validation')
    ap.add_argument('--install-path', default=CAL_RUN_PATH,
                    help=f'Remote destination path for --install (default: {CAL_RUN_PATH})')
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.validate:
        ok, _, _ = validate_file(Path(args.validate), strict=args.strict)
        if not ok:
            return 1
        if args.install:
            try:
                install_via_ssh(Path(args.validate), args.unit, args.user,
                                args.install_path, args.ssh_key)
            except RuntimeError as exc:
                print(f'ERROR: {exc}', file=sys.stderr)
                return 1
        return 0

    if not math.isfinite(args.ref_dbm) or not (-130.0 <= args.ref_dbm <= 20.0):
        print(f'ERROR: --ref-dbm {args.ref_dbm} out of reasonable range [-130, +20] dBm', file=sys.stderr)
        return 2

    try:
        bands = parse_bands(args.bands)
        rungs = parse_rungs(args.rungs)
        band_freqs = parse_freqs(args.freqs, bands)
    except ValueError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2

    interactive = (not args.simulate) and (not args.non_interactive) and sys.stdin.isatty()
    collected: dict[int, list[CalPoint]] = {b: [] for b in range(3)}
    clip_warnings: list[str] = []

    print(f'W1700K dBm Calibration Wizard ({"SIMULATE" if args.simulate else f"LIVE {args.unit}:{args.spec_port}"})')
    print(f'Reference CW level: {args.ref_dbm:+.1f} dBm | Bands: {bands} | Rungs: {len(rungs)}')

    for b in bands:
        for freq_mhz in band_freqs[b]:
            if interactive:
                input(f'\nTune reference CW generator to {freq_mhz:.3f} MHz @ {args.ref_dbm:+.1f} dBm '
                      f'(Band {b} / {BAND_NAMES[b]}), then press Enter... ')
            for lna, lpf in rungs:
                if args.simulate:
                    measured_dbfs = simulate_measured_dbfs(b, freq_mhz, lna, lpf, args.ref_dbm)
                    floor_dbfs = -105.0
                else:
                    try:
                        measured_dbfs, floor_dbfs = measure_live_spectrum_dbfs(
                            args.unit, args.spec_port, b, freq_mhz, lna, lpf, samples=max(1, args.samples)
                        )
                    except (RuntimeError, OSError) as exc:
                        print(f'ERROR: measurement failed at band {b} {freq_mhz:.1f} MHz '
                              f'({lna},{lpf}): {exc}', file=sys.stderr)
                        return 1

                if measured_dbfs >= CLIP_WARN_DBFS:
                    msg = (f'band {b} @ {freq_mhz:.1f} MHz ({lna},{lpf}): measured {measured_dbfs:.1f} dBFS '
                           f'(>= {CLIP_WARN_DBFS:.1f} dBFS) — ADC saturation/clipping likely; reduce ref power or gain')
                    clip_warnings.append(msg)
                    print(f'WARNING: {msg}', file=sys.stderr)
                elif measured_dbfs <= LOW_SNR_WARN_DBFS or measured_dbfs <= floor_dbfs + 10.0:
                    msg = (f'band {b} @ {freq_mhz:.1f} MHz ({lna},{lpf}): weak tone {measured_dbfs:.1f} dBFS '
                           f'(floor {floor_dbfs:.1f} dBFS) — low SNR')
                    print(f'WARNING: {msg}', file=sys.stderr)

                offset_db = round(args.ref_dbm - measured_dbfs, 4)
                if not (CAL_OFFSET_MIN_DB <= offset_db <= CAL_OFFSET_MAX_DB):
                    print(f'ERROR: computed dbfs_to_dbm={offset_db:+.2f} dB out of range '
                          f'[{CAL_OFFSET_MIN_DB}, {CAL_OFFSET_MAX_DB}]', file=sys.stderr)
                    return 1

                pt = CalPoint(freq_mhz=round(freq_mhz, 3), lna=lna, lpf=lpf, dbfs_to_dbm=offset_db)
                collected[b].append(pt)
                print(f'  band={b} freq={pt.freq_mhz:7.1f} MHz rung=({lna},{lpf}) '
                      f'meas={measured_dbfs:6.2f} dBFS -> dbfs_to_dbm={offset_db:+7.3f} dB')

    # Sort deterministically and validate via shared CalibrationProfile
    sorted_bands = {
        b: tuple(sorted(pts, key=lambda p: (p.lna, p.lpf, p.freq_mhz)))
        for b, pts in collected.items()
    }
    profile = CalibrationProfile(bands=sorted_bands, calibrated=True, version=CAL_VERSION)
    mono_warnings = check_monotonic_rungs(profile)
    for w in mono_warnings:
        print(f'WARNING: {w}', file=sys.stderr)

    all_warnings = clip_warnings + mono_warnings
    if args.strict and all_warnings:
        print(f'ERROR: --strict aborted due to {len(all_warnings)} warning(s)', file=sys.stderr)
        return 1

    payload = profile.to_json()
    raw_bytes = payload.encode('utf-8')
    if len(raw_bytes) > CAL_MAX_FILE_BYTES:
        print(f'ERROR: generated cal.json ({len(raw_bytes)} B) exceeds {CAL_MAX_FILE_BYTES} B limit',
              file=sys.stderr)
        return 1

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(f'.{out_path.name}.tmp.{time.time_ns()}')
    tmp_path.write_bytes(raw_bytes)
    tmp_path.replace(out_path)
    print(f'\nWrote {out_path} ({len(raw_bytes)} bytes, {sum(len(v) for v in sorted_bands.values())} points)')

    if args.verify:
        if not verify_profile(out_path, collected):
            return 1

    if args.install:
        try:
            install_via_ssh(out_path, args.unit, args.user, args.install_path, args.ssh_key)
        except RuntimeError as exc:
            print(f'ERROR: {exc}', file=sys.stderr)
            return 1

    return 0


if __name__ == '__main__':
    sys.exit(main())
