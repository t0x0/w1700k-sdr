#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Build what is compiled against the unit's kernel and for the unit: the w1700k_sdr module and
the static unit-side programs.

    uv run platform/linux/sdr.py              # module + clients
    uv run platform/linux/sdr.py module       # kernel/w1700k_sdr/build/w1700k_sdr.ko
    uv run platform/linux/sdr.py clients      # kernel/w1700k_sdr/build/<program>

The kernel itself is built by build.py beside this file. KDIR is a configured, built kernel
tree (default: platform/build/linux); CROSS_COMPILE the cross toolchain's prefix (default: the
one Buildroot built, falling back to `zig cc` / `ziglang` when absent). The module is the
kernel's own build system at work (Kbuild, through make); everything else is compiled from here.
"""
import argparse
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import cbuild                                  # noqa: E402
import service_manifest                        # noqa: E402

SDR = ROOT / 'kernel/w1700k_sdr'
HOST_BIN = ROOT / 'platform/build/buildroot/host/bin'
# source (kernel/w1700k_sdr/<name>.c): the program it becomes
SDR_CLIENTS = {'probe': 'mt7996-probe', 'download': 'mt7996-download', 'stream': 'mt7996-stream',
               'ctl': 'mt7996-ctl', 'ledd': 'w1700k-led'}
# Built the same way, but not clients of the driver: the reset button's service, the GPS
# receiver's power line, the low-power radio's reset line, and the link that hands either's
# serial port to a host.
UNIT_PROGRAMS = {'keyd': 'w1700k-key', 'gps': 'w1700k-gps-line', 'efr32': 'w1700k-efr32-line',
                 'port_link': 'w1700k-port-link'}
CFLAGS = ('-std=c11', '-O2', '-Wall', '-Wextra', '-Werror')


def cross():
    return os.environ.get('CROSS_COMPILE') or str(HOST_BIN / 'aarch64-buildroot-linux-musl-')


def environment():
    env = dict(os.environ)
    env['PATH'] = str(HOST_BIN) + os.pathsep + env.get('PATH', '')
    return env


def module():
    kdir = os.environ.get('KDIR') or str(ROOT / 'platform/build/linux')
    (SDR / 'build').mkdir(parents=True, exist_ok=True)
    command = ['make', '-C', kdir, 'ARCH=arm64', f'CROSS_COMPILE={cross()}', f'M={SDR}', f'MO={SDR / "build"}',
               f'-j{cbuild.jobs()}', 'modules']
    if subprocess.run(command, env=environment()).returncode:
        raise cbuild.BuildFailed('the module did not build')
    return SDR / 'build/w1700k_sdr.ko'


def clients():
    compiler, extra = cbuild.cross_compiler(HOST_BIN / 'aarch64-buildroot-linux-musl-', unit_cflags=())
    flags = [*CFLAGS, *extra, f'-I{ROOT / "include/uapi"}', f'-I{ROOT / "include"}', *cbuild.words('CFLAGS')]
    ldflags = ['-static', *cbuild.words('LDFLAGS')]
    built = []
    for source, name in {**SDR_CLIENTS, **UNIT_PROGRAMS}.items():
        cbuild.program(compiler, flags, [SDR / f'{source}.c'], SDR / 'build' / name, libs=['-lpthread', '-lm'],
                       ldflags=ldflags, objdir=SDR / 'build/obj')
        built.append(SDR / 'build' / name)
    return built


def _make_service_step(target, build_script, unit_artifacts):
    def _step():
        env = environment()
        env['CROSS_COMPILE'] = cross()
        if subprocess.run([sys.executable, str(ROOT / build_script), 'unit'], env=env).returncode:
            raise cbuild.BuildFailed(f'the {target} service did not build')
        paths = [ROOT / rel for rel in unit_artifacts]
        return paths[0] if len(paths) == 1 else paths
    _step.__name__ = target.replace('-', '_')
    _step.build_script = build_script
    _step.unit_artifacts = tuple(unit_artifacts)
    return _step


_MANIFEST = service_manifest.load_manifest()
_RX_SERVICE_TARGETS = _MANIFEST.build_targets(with_tx=False)
_ALL_SERVICE_TARGETS = _MANIFEST.build_targets(with_tx=True)
_TX_SERVICE_TARGETS = {k: v for k, v in _ALL_SERVICE_TARGETS.items() if k not in _RX_SERVICE_TARGETS}

RX_STEPS = {
    'module': module,
    'clients': clients,
    **{t: _make_service_step(t, script, bins) for t, (script, bins) in _RX_SERVICE_TARGETS.items()},
}
TX_STEPS = {
    t: _make_service_step(t, script, bins) for t, (script, bins) in _TX_SERVICE_TARGETS.items()
}
STEPS = {**RX_STEPS, **TX_STEPS}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('steps', nargs='*', metavar='STEP', help=', '.join(STEPS) + ' (default: RX-only; add --with-tx for tx)')
    tx_mode = parser.add_mutually_exclusive_group()
    tx_mode.add_argument('--with-tx', action='store_true', help='include the TX SDR service (services/tx) in default steps')
    tx_mode.add_argument('--without-tx', action='store_true', help='exclude the TX SDR service from default steps (default)')
    args = parser.parse_args(argv)
    unknown = [step for step in args.steps if step not in STEPS]
    if unknown:
        parser.error('unknown step: ' + ', '.join(unknown))
    with_tx = True if args.with_tx else (False if args.without_tx else os.environ.get('W1700K_TX') == '1')
    default_steps = list(STEPS) if with_tx else list(RX_STEPS)
    try:
        for step in args.steps or default_steps:
            STEPS[step]()
    except cbuild.BuildFailed as error:
        print(f'platform/linux/sdr.py: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
