# SPDX-License-Identifier: MIT
"""Adaptive pump_main coalescing policy, mock-kernel build checks, and UAPI ABI invariants."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_TESTS_DIR = Path(__file__).resolve().parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from kernel_build import INCLUDE, ROOT, SDR, TESTS, UAPI, CProgram, have_compiler

GCC = shutil.which('gcc')
CHECK_SRC = ROOT / 'tests' / 'pump_coalesce_check.c'

MOCK_KERNEL_ERRNO_H = """
#ifndef _MOCK_LINUX_ERRNO_H
#define _MOCK_LINUX_ERRNO_H
#include_next <linux/errno.h>
#endif
"""

MOCK_KERNEL_TYPES_H = """
#ifndef _MOCK_LINUX_TYPES_H
#define _MOCK_LINUX_TYPES_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
typedef int64_t s64;
typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef int32_t __s32;
typedef int64_t __s64;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef uint64_t __le64;
#define __aligned_u64 __u64 __attribute__((aligned(8)))
#endif
"""

MOCK_KERNEL_MATH64_H = """
#ifndef _MOCK_LINUX_MATH64_H
#define _MOCK_LINUX_MATH64_H
#include <linux/types.h>
static inline u64 div64_u64(u64 dividend, u64 divisor)
{
\treturn dividend / divisor;
}
#endif
"""

MOCK_KERNEL_PCI_SNIPPET = """
#include <linux/types.h>
#include <stdio.h>
#include "pump.h"
#include "pump_coalesce.h"

#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define IS_ENABLED(cfg) (cfg)
#define TASK_INTERRUPTIBLE 1
typedef struct { s64 counter; } atomic64_t;
static inline s64 atomic64_read(const atomic64_t *v) { return v->counter; }
static inline void atomic64_set(atomic64_t *v, s64 i) { v->counter = i; }
static inline void atomic64_add(s64 i, atomic64_t *v) { v->counter += i; }
static int mock_sig_pending;
static int mock_sleep_calls;
static unsigned long mock_last_min, mock_last_max;
static unsigned int mock_last_state;
static inline int signal_pending(void *t) { (void)t; return mock_sig_pending; }
static inline void usleep_range_state(unsigned long min, unsigned long max, unsigned int state)
{
\tmock_sleep_calls++;
\tmock_last_min = min;
\tmock_last_max = max;
\tmock_last_state = state;
}

struct mock_sdr_device {
\tchar bdf[16];
\tbool online, suspended, dma_exposed, ctl_pumping, removing;
\tvoid *ctl_req;
\tu32 pump_coalesce_us;
\tatomic64_t pump_sleeps;
};

struct mock_pump_ctx {
\tstruct mock_sdr_device *sdr;
\tu64 sleeps_reported;
};

static int pump_coalesce_us = SDR_PUMP_COALESCE_AUTO;

static int mock_coalesce_param(void *ctx)
{
\t(void)ctx;
\tif (!IS_ENABLED(CONFIG_HIGH_RES_TIMERS))
\t\treturn 0;
\treturn READ_ONCE(pump_coalesce_us);
}

static bool mock_pump_sleep(void *ctx, u32 usec)
{
\tstruct mock_pump_ctx *p = ctx;
\tvoid *current = NULL;

\tif (!IS_ENABLED(CONFIG_HIGH_RES_TIMERS) || !usec ||
\t    signal_pending(current) || READ_ONCE(p->sdr->removing) ||
\t    READ_ONCE(p->sdr->ctl_req))
\t\treturn false;
\tusleep_range_state(usec, usec + SDR_PUMP_COALESCE_SLACK_US, TASK_INTERRUPTIBLE);
\treturn true;
}

static void mock_coalesce_update(void *ctx, u32 active_us, u64 sleeps)
{
\tstruct mock_pump_ctx *p = ctx;

\tWRITE_ONCE(p->sdr->pump_coalesce_us, active_us);
\tif (sleeps > p->sleeps_reported) {
\t\tatomic64_add((s64)(sleeps - p->sleeps_reported), &p->sdr->pump_sleeps);
\t\tp->sleeps_reported = sleeps;
\t}
}

static int mock_format_status(const struct mock_sdr_device *sdr, char *out, size_t cap)
{
\treturn snprintf(out, cap,
\t\t"{\\"abi\\":%u,\\"driver\\":\\"w1700k_sdr\\",\\"pci\\":\\"%s\\",\\"online\\":%s,"
\t\t"\\"suspended\\":%s,\\"dma_exposed\\":%s,\\"streaming\\":%s,"
\t\t"\\"pump_coalesce_us\\":%u,\\"pump_sleeps\\":%llu}\\n",
\t\tW1700K_SDR_ABI_VERSION, sdr->bdf,
\t\tsdr->online ? "true" : "false",
\t\tsdr->suspended ? "true" : "false",
\t\tsdr->dma_exposed ? "true" : "false",
\t\tsdr->ctl_pumping ? "true" : "false",
\t\tREAD_ONCE(sdr->pump_coalesce_us),
\t\t(unsigned long long)atomic64_read(&sdr->pump_sleeps));
}

int main(void)
{
\tstruct mock_sdr_device dev = {
\t\t.bdf = "0000:01:00.0", .online = true, .dma_exposed = true, .ctl_pumping = true,
\t};
\tstruct mock_pump_ctx ctx = { .sdr = &dev };
\tchar buf[256];
\tint n;

\tatomic64_set(&dev.pump_sleeps, 0);
#if CONFIG_HIGH_RES_TIMERS
\tif (mock_coalesce_param(&ctx) != -1)
\t\treturn 1;
\tif (!mock_pump_sleep(&ctx, 50) || mock_sleep_calls != 1 ||
\t    mock_last_min != 50 || mock_last_max != 75 || mock_last_state != TASK_INTERRUPTIBLE)
\t\treturn 2;
\tmock_sig_pending = 1;
\tif (mock_pump_sleep(&ctx, 50) || mock_sleep_calls != 1)
\t\treturn 3;
\tmock_sig_pending = 0;
\tdev.ctl_req = (void *)1;
\tif (mock_pump_sleep(&ctx, 50) || mock_sleep_calls != 1)
\t\treturn 4;
\tdev.ctl_req = NULL;
\tmock_coalesce_update(&ctx, 50, 42);
\tmock_coalesce_update(&ctx, 100, 45);
\tif (dev.pump_coalesce_us != 100 || atomic64_read(&dev.pump_sleeps) != 45)
\t\treturn 5;
#else
\tif (mock_coalesce_param(&ctx) != 0)
\t\treturn 11;
\tif (mock_pump_sleep(&ctx, 50) || mock_sleep_calls != 0)
\t\treturn 12;
\tmock_coalesce_update(&ctx, 0, 0);
\tif (dev.pump_coalesce_us != 0 || atomic64_read(&dev.pump_sleeps) != 0)
\t\treturn 13;
#endif
\tn = mock_format_status(&dev, buf, sizeof(buf));
\tif (n <= 0 || (size_t)n >= sizeof(buf))
\t\treturn 6;
\tfputs(buf, stdout);
\treturn 0;
}
"""


def _write_kernel_stubs(inc_dir: Path):
    linux = inc_dir / 'linux'
    linux.mkdir(parents=True, exist_ok=True)
    (linux / 'errno.h').write_text(MOCK_KERNEL_ERRNO_H)
    (linux / 'types.h').write_text(MOCK_KERNEL_TYPES_H)
    (linux / 'math64.h').write_text(MOCK_KERNEL_MATH64_H)
    # Minimal linux/ioctl.h delegating to system header
    (linux / 'ioctl.h').write_text('#include_next <linux/ioctl.h>\n')


@unittest.skipUnless(GCC is not None, 'needs gcc')
class PumpCoalesceTests(unittest.TestCase):
    def _compile_and_run_check(self, extra_flags):
        with tempfile.TemporaryDirectory(prefix='w1700k-pump-coalesce-') as td:
            out = Path(td) / 'pump_coalesce_check'
            cmd = [
                GCC, '-std=gnu11', *extra_flags,
                '-I', str(TESTS), '-I', str(SDR), '-I', str(UAPI), '-I', str(INCLUDE),
                str(CHECK_SRC), '-o', str(out),
            ]
            build = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, f'compile failed:\n{build.stderr}')
            run = subprocess.run([str(out)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, f'run failed:\n{run.stderr}\n{run.stdout}')
            self.assertIn('pump_coalesce_check:', run.stdout)

    def test_gcc_os_werror_stack_usage(self):
        self._compile_and_run_check([
            '-Os', '-Wall', '-Wextra', '-Werror', '-Wstack-usage=16384',
        ])

    def test_gcc_o3_asan_ubsan(self):
        self._compile_and_run_check([
            '-O3', '-g', '-Wall', '-Wextra', '-Werror',
            '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
        ])

    def test_mock_kernel_pump_compile_os_and_o3(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-mock-kbuild-') as td:
            tmp = Path(td)
            inc = tmp / 'include'
            _write_kernel_stubs(inc)
            for opt in (['-Os', '-Wstack-usage=16384'], ['-O3']):
                obj = tmp / f'pump_{opt[0].lstrip("-")}.o'
                cmd = [
                    GCC, '-std=gnu11', '-D__KERNEL__', *opt,
                    '-Wall', '-Wextra', '-Werror',
                    '-c', '-I', str(inc), '-I', str(SDR), '-I', str(UAPI), '-I', str(INCLUDE),
                    str(SDR / 'pump.c'), '-o', str(obj),
                ]
                res = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f'mock-kernel pump.c {opt} failed:\n{res.stderr}')

    def test_mock_kernel_pci_hooks_and_status_json(self):
        with tempfile.TemporaryDirectory(prefix='w1700k-mock-pci-') as td:
            tmp = Path(td)
            inc = tmp / 'include'
            _write_kernel_stubs(inc)
            src = tmp / 'mock_pci.c'
            src.write_text(MOCK_KERNEL_PCI_SNIPPET)
            for hrtimers, exp_us, exp_sleeps in ((0, 0, 0), (1, 100, 45)):
                with self.subTest(CONFIG_HIGH_RES_TIMERS=hrtimers):
                    exe = tmp / f'mock_pci_{hrtimers}'
                    cmd = [
                        GCC, '-std=gnu11', '-D__KERNEL__',
                        f'-DCONFIG_HIGH_RES_TIMERS={hrtimers}', '-Os',
                        '-Wall', '-Wextra', '-Werror', '-Wstack-usage=16384',
                        '-I', str(inc), '-I', str(SDR), '-I', str(UAPI), '-I', str(INCLUDE),
                        str(src), '-o', str(exe),
                    ]
                    build = subprocess.run(cmd, capture_output=True, text=True)
                    self.assertEqual(build.returncode, 0, build.stderr)
                    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
                    self.assertEqual(run.returncode, 0, run.stderr)
                    status = json.loads(run.stdout)
                    self.assertEqual(status['abi'], 5)
                    self.assertEqual(status['driver'], 'w1700k_sdr')
                    self.assertEqual(status['pump_coalesce_us'], exp_us)
                    self.assertEqual(status['pump_sleeps'], exp_sleeps)
                    # Must stay well inside Hub diag.c raw[320] buffer.
                    self.assertLess(len(run.stdout), 256)

    def test_pci_source_exposes_module_param_and_status_fields(self):
        pci_text = (SDR / 'pci.c').read_text()
        self.assertRegex(pci_text, r'module_param\(\s*pump_coalesce_us\s*,\s*int\s*,\s*0644\s*\)')
        self.assertIn('MODULE_PARM_DESC(pump_coalesce_us', pci_text)
        self.assertIn(r'\"pump_coalesce_us\":%u', pci_text)
        self.assertIn(r'\"pump_sleeps\":%llu', pci_text)
        self.assertIn('usleep_range_state(', pci_text)
        self.assertIn('TASK_INTERRUPTIBLE', pci_text)
        self.assertGreaterEqual(pci_text.count('IS_ENABLED(CONFIG_HIGH_RES_TIMERS)'), 2)

    @unittest.skipUnless(have_compiler(), 'needs a C compiler')
    def test_uapi_abi_unchanged_and_strict_c99(self):
        prog = CProgram('uapi-test.c')
        self.addCleanup(prog.close)
        res = prog.run()
        self.assertEqual(res.returncode, 0, res.stderr)
        layout = json.loads(res.stdout)
        self.assertEqual(layout['abi'], 5)
        self.assertEqual(layout['w1700k_sdr_stream_rx'], 208)
        self.assertEqual(layout['W1700K_SDR_STREAM_RX'], 0xc0d0511f)
        # Verify W1700K_SDR_STREAM_NO_COALESCE is strict C99 clean
        uapi_text = (UAPI / 'w1700k_sdr.h').read_text()
        self.assertIn('W1700K_SDR_STREAM_NO_COALESCE', uapi_text)
        c99 = subprocess.run(
            [GCC, '-std=c99', '-pedantic', '-Wall', '-Wextra', '-Werror',
             '-fsyntax-only', '-I', str(UAPI), str(TESTS / 'uapi-test.c')],
            capture_output=True, text=True,
        )
        self.assertEqual(c99.returncode, 0, c99.stderr)


if __name__ == '__main__':
    unittest.main()
