# SPDX-License-Identifier: MIT
"""Per-band absolute dBm calibration profile loader & lookup (cal.json).

Implements the exact same schema, validation rules, linear frequency interpolation,
and nearest-rung gain-step fallback as services/common/src/cal.{h,c} so on-unit
daemons and host tools agree to < 1e-12 dB (well within 0.01 dB).

Search order (never mounts or touches /durable):
  1. Explicit path (--cal / explicit_path)
  2. W1700K_CAL_PATH environment variable
  3. /etc/w1700k/cal.json
  4. /run/w1700k-cal.json
"""
from __future__ import annotations

from dataclasses import dataclass
import errno
import json
import math
import os
from pathlib import Path
import stat

CAL_VERSION = 1
CAL_NUM_BANDS = 3
CAL_MAX_FILE_BYTES = 65536
CAL_MAX_POINTS = 512
CAL_LNA_MIN, CAL_LNA_MAX = 0, 4
CAL_LPF_MIN, CAL_LPF_MAX = 0, 9
CAL_OFFSET_MIN_DB, CAL_OFFSET_MAX_DB = -150.0, 50.0
CAL_FREQ_MIN_MHZ, CAL_FREQ_MAX_MHZ = 1.0, 20000.0

CAL_ENV_PATH = 'W1700K_CAL_PATH'
CAL_ETC_PATH = '/etc/w1700k/cal.json'
CAL_RUN_PATH = '/run/w1700k-cal.json'

# Measured relative LNA gain above LNA=0 (matching services/common/src/cal.c and
# services/sniffer/src/main.c forced-gain ladder: 0, 5.6, 11.4, 17.5, 24.3 dB below LNA=4).
LNA_GAIN_DB = (0.0, 6.8, 12.9, 18.7, 24.3)
LPF_STEP_DB = 2.0


class CalError(ValueError):
    """Raised when a calibration profile fails strict validation or loading."""


@dataclass(frozen=True)
class CalPoint:
    freq_mhz: float
    lna: int
    lpf: int
    dbfs_to_dbm: float


def rung_gain_db(lna: int, lpf: int) -> float:
    """Nominal relative front-end gain (dB above LNA=0, LPF=0) for nearest-rung fallback."""
    clna = max(CAL_LNA_MIN, min(CAL_LNA_MAX, int(lna)))
    clpf = max(CAL_LPF_MIN, min(CAL_LPF_MAX, int(lpf)))
    return LNA_GAIN_DB[clna] + LPF_STEP_DB * float(clpf)


def _reject_constant(token: str):
    raise CalError(f'non-finite JSON constant not allowed: {token}')


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise CalError(f'duplicate JSON key: {k!r}')
        out[k] = v
    return out


def _as_exact_int(val: object, name: str, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise CalError(f'{name} must be an integer')
    if val < lo or val > hi:
        raise CalError(f'{name}={val} out of range [{lo}, {hi}]')
    return val


def _as_finite_float(val: object, name: str, lo: float, hi: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise CalError(f'{name} must be a number')
    f = float(val)
    if not math.isfinite(f) or f < lo or f > hi:
        raise CalError(f'{name}={val!r} out of range [{lo}, {hi}]')
    return f


def _interp_rung(pts: tuple[CalPoint, ...], lna: int, lpf: int, freq_mhz: float) -> float | None:
    rung = [p for p in pts if p.lna == lna and p.lpf == lpf]
    if not rung:
        return None
    if freq_mhz <= rung[0].freq_mhz:
        return rung[0].dbfs_to_dbm
    if freq_mhz >= rung[-1].freq_mhz:
        return rung[-1].dbfs_to_dbm
    for i in range(len(rung) - 1):
        a, b = rung[i], rung[i + 1]
        if a.freq_mhz <= freq_mhz <= b.freq_mhz:
            df = b.freq_mhz - a.freq_mhz
            if df <= 0.0:
                return a.dbfs_to_dbm
            t = (freq_mhz - a.freq_mhz) / df
            return a.dbfs_to_dbm + t * (b.dbfs_to_dbm - a.dbfs_to_dbm)
    return rung[-1].dbfs_to_dbm


class CalibrationProfile:
    """Per-band absolute dBm calibration profile."""

    def __init__(self, bands: dict[int, tuple[CalPoint, ...]] | None = None,
                 calibrated: bool = False, version: int = 0, path: str = ''):
        self.calibrated = bool(calibrated)
        self.version = int(version)
        self.path = str(path)
        self.bands: dict[int, tuple[CalPoint, ...]] = {
            b: tuple((bands or {}).get(b, ())) for b in range(CAL_NUM_BANDS)
        }

    @classmethod
    def empty(cls) -> CalibrationProfile:
        return cls(calibrated=False, version=0, path='')

    @classmethod
    def from_json(cls, data: str | bytes, path: str = '') -> CalibrationProfile:
        raw = data.encode('utf-8') if isinstance(data, str) else bytes(data)
        if not raw:
            raise CalError('empty calibration JSON')
        if len(raw) > CAL_MAX_FILE_BYTES:
            raise CalError(f'calibration JSON exceeds {CAL_MAX_FILE_BYTES} bytes')
        if b'\x00' in raw:
            raise CalError('NUL byte in calibration JSON')
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise CalError(f'invalid UTF-8 in cal.json: {exc}') from exc
        try:
            obj = json.loads(text, parse_constant=_reject_constant,
                             object_pairs_hook=_no_duplicate_keys)
        except CalError:
            raise
        except ValueError as exc:
            raise CalError(f'malformed cal.json: {exc}') from exc
        return cls.from_dict(obj, path=path)

    @classmethod
    def from_dict(cls, obj: object, path: str = '') -> CalibrationProfile:
        if not isinstance(obj, dict):
            raise CalError('cal.json root must be a JSON object')
        if 'version' not in obj or 'bands' not in obj:
            raise CalError('cal.json missing required "version" or "bands"')
        version = _as_exact_int(obj['version'], 'version', CAL_VERSION, CAL_VERSION)
        raw_bands = obj['bands']
        if not isinstance(raw_bands, dict):
            raise CalError('"bands" must be a JSON object')

        parsed: dict[int, tuple[CalPoint, ...]] = {b: () for b in range(CAL_NUM_BANDS)}
        total = 0
        for key, arr in raw_bands.items():
            if key not in ('0', '1', '2'):
                raise CalError(f'invalid band key {key!r} (expected "0", "1", or "2")')
            if not isinstance(arr, list):
                raise CalError(f'band "{key}" must be a JSON array')
            if len(arr) > CAL_MAX_POINTS:
                raise CalError(f'band "{key}" exceeds {CAL_MAX_POINTS} points')
            pts: list[CalPoint] = []
            for item in arr:
                if not isinstance(item, dict):
                    raise CalError(f'band "{key}" entry must be a JSON object')
                for req in ('freq_mhz', 'lna', 'lpf', 'dbfs_to_dbm'):
                    if req not in item:
                        raise CalError(f'calibration point missing required field {req!r}')
                pts.append(CalPoint(
                    freq_mhz=_as_finite_float(item['freq_mhz'], 'freq_mhz',
                                              CAL_FREQ_MIN_MHZ, CAL_FREQ_MAX_MHZ),
                    lna=_as_exact_int(item['lna'], 'lna', CAL_LNA_MIN, CAL_LNA_MAX),
                    lpf=_as_exact_int(item['lpf'], 'lpf', CAL_LPF_MIN, CAL_LPF_MAX),
                    dbfs_to_dbm=_as_finite_float(item['dbfs_to_dbm'], 'dbfs_to_dbm',
                                                 CAL_OFFSET_MIN_DB, CAL_OFFSET_MAX_DB),
                ))
            pts.sort(key=lambda p: (p.lna, p.lpf, p.freq_mhz))
            for i in range(1, len(pts)):
                if (pts[i].lna == pts[i - 1].lna and pts[i].lpf == pts[i - 1].lpf and
                        abs(pts[i].freq_mhz - pts[i - 1].freq_mhz) < 1e-9):
                    raise CalError(
                        f'duplicate (lna={pts[i].lna}, lpf={pts[i].lpf}, freq_mhz={pts[i].freq_mhz}) in band "{key}"'
                    )
            parsed[int(key)] = tuple(pts)
            total += len(pts)

        if total == 0:
            raise CalError('cal.json contains zero calibration points')
        return cls(bands=parsed, calibrated=True, version=version, path=path)

    @classmethod
    def load_file(cls, path: str | Path) -> CalibrationProfile:
        p = Path(path)
        try:
            st = p.stat()
        except OSError as exc:
            raise CalError(f'{p}: {exc}') from exc
        if not stat.S_ISREG(st.st_mode):
            raise CalError(f'{p}: not a regular file')
        if st.st_size <= 0 or st.st_size > CAL_MAX_FILE_BYTES:
            raise CalError(f'{p}: size {st.st_size} out of range (1..{CAL_MAX_FILE_BYTES} bytes)')
        with p.open('rb') as fh:
            raw = fh.read(CAL_MAX_FILE_BYTES + 1)
        if len(raw) > CAL_MAX_FILE_BYTES:
            raise CalError(f'{p}: file exceeds {CAL_MAX_FILE_BYTES} bytes')
        return cls.from_json(raw, path=str(p))

    @classmethod
    def load_default(cls, explicit_path: str | Path | None = None,
                     env_path: str | None = None,
                     etc_path: str | Path | None = CAL_ETC_PATH,
                     run_path: str | Path | None = CAL_RUN_PATH) -> CalibrationProfile:
        if explicit_path is not None and str(explicit_path):
            return cls.load_file(explicit_path)
        env_val = os.environ.get(CAL_ENV_PATH) if env_path is None else env_path
        if env_val:
            return cls.load_file(env_val)
        for cand in (etc_path, run_path):
            if not cand:
                continue
            p = Path(cand)
            try:
                p.stat()
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    continue
                raise CalError(f'{p}: {exc}') from exc
            return cls.load_file(p)
        return cls.empty()

    def lookup(self, band: int, freq_mhz: float, lna: int, lpf: int,
               allow_fallback: bool = True) -> tuple[float, bool] | None:
        """Return (offset_db, exact_rung) so dBm = dBFS + offset_db, or None if unavailable."""
        if not self.calibrated:
            return None
        if isinstance(band, bool) or not isinstance(band, int) or not 0 <= band < CAL_NUM_BANDS:
            return None
        if isinstance(freq_mhz, bool) or not isinstance(freq_mhz, (int, float)):
            return None
        f = float(freq_mhz)
        if not math.isfinite(f) or f < CAL_FREQ_MIN_MHZ or f > CAL_FREQ_MAX_MHZ:
            return None
        if isinstance(lna, bool) or not isinstance(lna, int) or not CAL_LNA_MIN <= lna <= CAL_LNA_MAX:
            return None
        if isinstance(lpf, bool) or not isinstance(lpf, int) or not CAL_LPF_MIN <= lpf <= CAL_LPF_MAX:
            return None

        pts = self.bands.get(band, ())
        if not pts:
            return None

        exact = _interp_rung(pts, lna, lpf, f)
        if exact is not None:
            return (exact, True) if math.isfinite(exact) else None
        if not allow_fallback:
            return None

        target_g = rung_gain_db(lna, lpf)
        rungs = sorted({(p.lna, p.lpf) for p in pts})
        best_lna = -1
        best_lpf = -1
        best_diff = 1e30
        for rlna, rlpf in rungs:
            g = rung_gain_db(rlna, rlpf)
            diff = abs(target_g - g)
            better = False
            if best_lna < 0:
                better = True
            elif diff + 1e-12 < best_diff:
                better = True
            elif abs(diff - best_diff) <= 1e-12:
                dlna_new, dlna_old = abs(lna - rlna), abs(lna - best_lna)
                dlpf_new, dlpf_old = abs(lpf - rlpf), abs(lpf - best_lpf)
                if dlna_new < dlna_old:
                    better = True
                elif dlna_new == dlna_old and dlpf_new < dlpf_old:
                    better = True
                elif dlna_new == dlna_old and dlpf_new == dlpf_old and (
                    rlna > best_lna or (rlna == best_lna and rlpf > best_lpf)
                ):
                    better = True
            if better:
                best_lna, best_lpf, best_diff = rlna, rlpf, diff

        if best_lna < 0:
            return None
        ref_val = _interp_rung(pts, best_lna, best_lpf, f)
        if ref_val is None:
            return None
        val = ref_val - (target_g - rung_gain_db(best_lna, best_lpf))
        return (val, False) if math.isfinite(val) else None

    def dbfs_to_dbm_offset(self, band: int, freq_mhz: float, lna: int, lpf: int,
                           allow_fallback: bool = True) -> float | None:
        res = self.lookup(band, freq_mhz, lna, lpf, allow_fallback=allow_fallback)
        return None if res is None else res[0]

    def dbfs_to_dbm(self, dbfs: float, band: int, freq_mhz: float, lna: int, lpf: int,
                    allow_fallback: bool = True) -> float | None:
        off = self.dbfs_to_dbm_offset(band, freq_mhz, lna, lpf, allow_fallback=allow_fallback)
        return None if off is None else float(dbfs) + off

    def to_dict(self) -> dict[str, object]:
        bands_out: dict[str, list[dict[str, object]]] = {}
        for b in range(CAL_NUM_BANDS):
            pts = sorted(self.bands.get(b, ()), key=lambda p: (p.lna, p.lpf, p.freq_mhz))
            if pts:
                bands_out[str(b)] = [
                    {
                        'freq_mhz': round(p.freq_mhz, 3),
                        'lna': p.lna,
                        'lpf': p.lpf,
                        'dbfs_to_dbm': round(p.dbfs_to_dbm, 4),
                    }
                    for p in pts
                ]
        return {'version': CAL_VERSION, 'bands': bands_out}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=False) + '\n'


def load_default_safe(explicit_path: str | Path | None = None) -> CalibrationProfile:
    """Load default calibration profile, falling back cleanly to empty() on any error."""
    try:
        return CalibrationProfile.load_default(explicit_path=explicit_path)
    except CalError:
        return CalibrationProfile.empty()
