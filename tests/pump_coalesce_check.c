// SPDX-License-Identifier: GPL-2.0-only
/*
 * Adaptive pump coalescing policy and full sdr_pump_run() simulation tests.
 *
 * Compiled and executed under both -Os -Wall -Wextra -Werror -Wstack-usage=16384
 * and -O3 -Wall -Wextra -Werror with ASAN+UBSAN.
 */
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"
#include "pump.c"

#define NS_PER_US 1000ULL
#define NS_PER_MS 1000000ULL

static void test_policy_matrix(void)
{
	/* 320 Msps (>= 240 Msps): ALWAYS 0 us, even with explicit positive param. */
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, false, 320) == 0);
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, false, 240) == 0);
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, false, 640) == 0);
	CHECK(sdr_pump_coalesce_target_us(100, false, false, 320) == 0);
	CHECK(sdr_pump_coalesce_target_us(500, false, false, 240) == 0);

	/* Zero-copy UDP export: ALWAYS 0 us across all rates and params. */
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, true, false, 40) == 0);
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, true, false, 80) == 0);
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, true, false, 160) == 0);
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, true, false, 320) == 0);
	CHECK(sdr_pump_coalesce_target_us(200, true, false, 40) == 0);
	CHECK(sdr_pump_coalesce_target_us(500, true, false, 160) == 0);

	/* Per-stream W1700K_SDR_STREAM_NO_COALESCE flag: ALWAYS 0 us. */
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, true, 40) == 0);
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, true, 160) == 0);
	CHECK(sdr_pump_coalesce_target_us(100, false, true, 80) == 0);

	/* Startup warmup (rate_msps == 0): 0 us until rate is measured. */
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, false, 0) == 0);
	CHECK(sdr_pump_coalesce_target_us(100, false, false, 0) == 0);

	/* 160 Msps local RX: 50 us; fill < 0.5% (5 permille) even with +25 us slack. */
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, false, 160) == 50);
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, false, 121) == 50);
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, false, 239) == 50);
	CHECK(sdr_pump_coalesce_fill_permille(50, 160, 1536, 8192) < 5);
	CHECK(sdr_pump_coalesce_fill_permille(50 + SDR_PUMP_COALESCE_SLACK_US, 160, 1536, 8192) < 5);

	/* 40 / 80 Msps local RX: 100 us; fill < 0.5%. */
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, false, 40) == 100);
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, false, 80) == 100);
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, false, 120) == 100);
	CHECK(sdr_pump_coalesce_target_us(SDR_PUMP_COALESCE_AUTO, false, false, 1) == 100);
	CHECK(sdr_pump_coalesce_fill_permille(100 + SDR_PUMP_COALESCE_SLACK_US, 80, 1536, 8192) < 5);
	CHECK(sdr_pump_coalesce_fill_permille(100 + SDR_PUMP_COALESCE_SLACK_US, 40, 1536, 8192) < 5);

	/* Explicit 0 disables coalescing everywhere. */
	CHECK(sdr_pump_coalesce_target_us(0, false, false, 40) == 0);
	CHECK(sdr_pump_coalesce_target_us(0, false, false, 80) == 0);
	CHECK(sdr_pump_coalesce_target_us(0, false, false, 160) == 0);

	/* Negative values < -1 behave as adaptive (never underflow). */
	CHECK(sdr_pump_coalesce_target_us(-42, false, false, 160) == 50);
	CHECK(sdr_pump_coalesce_target_us(INT_MIN, false, false, 80) == 100);

	/* Explicit 1..500 cap, clamped at <= 500 us (< 3.0% = 30 permille at 160 Msps). */
	CHECK(sdr_pump_coalesce_target_us(1, false, false, 160) == 1);
	CHECK(sdr_pump_coalesce_target_us(200, false, false, 160) == 200);
	CHECK(sdr_pump_coalesce_target_us(500, false, false, 160) == 500);
	CHECK(sdr_pump_coalesce_target_us(501, false, false, 160) == 500);
	CHECK(sdr_pump_coalesce_target_us(10000, false, false, 40) == 500);
	CHECK(sdr_pump_coalesce_target_us(INT_MAX, false, false, 160) == 500);
	CHECK(sdr_pump_coalesce_fill_permille(500, 160, 1536, 8192) < 30);
	CHECK(sdr_pump_coalesce_fill_permille(500 + SDR_PUMP_COALESCE_SLACK_US, 160, 1536, 8192) < 30);
}

static void test_sweep_gating_and_backlog(void)
{
	struct sdr_pump_coalesce c;

	sdr_pump_coalesce_init(&c, SDR_PUMP_COALESCE_AUTO, false, false, 1536, 8192);
	CHECK(c.backlog_limit == 192);
	CHECK(c.active_us == 0);

	/* Simulate 10 ms at 160 Msps (781 slices). */
	sdr_pump_coalesce_sample(&c, 100 * NS_PER_MS, 1);
	CHECK(c.active_us == 0);
	sdr_pump_coalesce_sample(&c, 110 * NS_PER_MS, 1 + 781);
	CHECK(c.rate_msps >= 158 && c.rate_msps <= 162);
	CHECK(c.active_us == 50);

	/* Non-empty sweep MUST NEVER sleep. */
	CHECK(sdr_pump_coalesce_sleep_us(&c, 1, false, false) == 0);
	CHECK(sdr_pump_coalesce_sleep_us(&c, 4, false, false) == 0);
	CHECK(sdr_pump_coalesce_sweep(&c, 4, false, false) == 0);
	CHECK(c.last_backlog == 4);

	/* Empty sweep with low backlog sleeps for active_us. */
	CHECK(sdr_pump_coalesce_sleep_us(&c, 0, false, false) == 50);
	CHECK(sdr_pump_coalesce_sweep(&c, 0, false, false) == 50);

	/* Stopping or interrupted MUST NOT sleep. */
	CHECK(sdr_pump_coalesce_sleep_us(&c, 0, true, false) == 0);
	CHECK(sdr_pump_coalesce_sleep_us(&c, 0, false, true) == 0);
	CHECK(sdr_pump_coalesce_sweep(&c, 0, true, false) == 0);
	CHECK(sdr_pump_coalesce_sweep(&c, 0, false, true) == 0);

	/* High backlog (>= 192) suppresses sleeping until empty sweeps decay it. */
	CHECK(sdr_pump_coalesce_sweep(&c, 256, false, false) == 0);
	CHECK(c.last_backlog == 256);
	CHECK(sdr_pump_coalesce_sleep_us(&c, 0, false, false) == 0);
	CHECK(sdr_pump_coalesce_sweep(&c, 0, false, false) == 0);
	CHECK(c.last_backlog == 128);
	CHECK(sdr_pump_coalesce_sleep_us(&c, 0, false, false) == 50);
	CHECK(sdr_pump_coalesce_sweep(&c, 0, false, false) == 50);

	/* Mid-stream rate jump to 320 Msps immediately disables coalescing. */
	sdr_pump_coalesce_sample(&c, 120 * NS_PER_MS, 1 + 781 + 1563);
	CHECK(c.rate_msps >= 318 && c.rate_msps <= 322);
	CHECK(c.active_us == 0);
	CHECK(sdr_pump_coalesce_sweep(&c, 0, false, false) == 0);

	/* Mid-stream drop to 80 Msps restores 100 us coalescing. */
	sdr_pump_coalesce_sample(&c, 130 * NS_PER_MS, 1 + 781 + 1563 + 391);
	CHECK(c.rate_msps >= 78 && c.rate_msps <= 82);
	CHECK(c.active_us == 100);
	CHECK(sdr_pump_coalesce_sweep(&c, 0, false, false) == 100);

	/* Live module param override to 0 resets rate/window to force a fresh warmup. */
	sdr_pump_coalesce_set_param(&c, 0);
	CHECK(c.active_us == 0 && c.rate_msps == 0 &&
	      c.win_start_ns == 0 && c.win_start_buffers == 0);

	/* Regression: 80 Msps -> param 0 -> jumps to 320 Msps -> param -1 MUST NOT
	 * activate stale 100 us or average over stale window; stays 0 us throughout. */
	sdr_pump_coalesce_sample(&c, 135 * NS_PER_MS, 10000);
	CHECK(c.active_us == 0 && c.rate_msps == 0 && c.win_start_ns == 0);
	sdr_pump_coalesce_set_param(&c, SDR_PUMP_COALESCE_AUTO);
	CHECK(c.active_us == 0); /* fresh warmup: never uses stale 80 Msps */
	sdr_pump_coalesce_sample(&c, 140 * NS_PER_MS, 11000);
	CHECK(c.active_us == 0 && c.win_start_ns == 140 * NS_PER_MS);
	sdr_pump_coalesce_sample(&c, 150 * NS_PER_MS, 11000 + 1563); /* 320 Msps */
	CHECK(c.rate_msps >= 318 && c.rate_msps <= 322);
	CHECK(c.active_us == 0);

	/* Toggle 0 -> -1 while at 80 Msps: stays 0 during fresh warmup, then 100 us. */
	sdr_pump_coalesce_set_param(&c, 0);
	sdr_pump_coalesce_set_param(&c, SDR_PUMP_COALESCE_AUTO);
	CHECK(c.active_us == 0);
	sdr_pump_coalesce_sample(&c, 160 * NS_PER_MS, 20000);
	CHECK(c.active_us == 0);
	sdr_pump_coalesce_sample(&c, 170 * NS_PER_MS, 20000 + 391);
	CHECK(c.rate_msps >= 78 && c.rate_msps <= 82);
	CHECK(c.active_us == 100);

	/* Live module param override > 500 clamps cleanly. */
	sdr_pump_coalesce_set_param(&c, 9999);
	CHECK(c.active_us == 500);

	/* Overflow protection on pathological completion delta. */
	sdr_pump_coalesce_sample(&c, 180 * NS_PER_MS, UINT64_MAX);
	CHECK(c.rate_msps == UINT32_MAX);
	CHECK(c.active_us == 0);
}

/* End-to-end simulation of sdr_pump_run() with coalescing hooks. */
struct sim_ctx {
	u64 t;
	u64 period_ns;
	u64 next_at;
	u64 seq;
	u64 signal_at;
	u64 burst_at;
	u32 burst_count;
	int param_us;
	bool stop_seen;
	u32 last_reaped_before_service;
	u32 cur_sweep_reaped;
	u32 last_sleep_us;
	u32 max_sleep_us;
	u32 min_sleep_us;
	u32 peak_active_us;
	u32 final_active_us;
	u64 sleep_calls;
	u64 reported_sleeps;
	u64 idle_polls;
	bool slept_after_nonempty;
	bool slept_while_stopping;
	bool slept_after_signal;
};

static int sim_next(void *v, u32 *ctrl, u64 *seq)
{
	struct sim_ctx *s = v;

	if (s->burst_at && s->t >= s->burst_at && s->burst_count) {
		s->burst_count--;
		*seq = s->seq++;
		*ctrl = (8192U << 16) | 0xc0000000U;
		s->cur_sweep_reaped++;
		return 0;
	}
	if (s->stop_seen || s->t < s->next_at) {
		s->last_reaped_before_service = s->cur_sweep_reaped;
		s->cur_sweep_reaped = 0;
		return -EAGAIN;
	}
	s->next_at += s->period_ns;
	*seq = s->seq++;
	*ctrl = (8192U << 16) | 0xc0000000U;
	s->cur_sweep_reaped++;
	return 0;
}

static int sim_stop(void *v, u32 address, u32 value)
{
	struct sim_ctx *s = v;

	(void)address;
	(void)value;
	s->stop_seen = true;
	return 0;
}

static void sim_service(void *v, bool idle)
{
	struct sim_ctx *s = v;

	if (idle) {
		s->idle_polls++;
		/* Legacy poll advances simulated clock by 1 us per empty poll. */
		s->t += NS_PER_US;
	}
}

static bool sim_interrupted(void *v, bool *fatal)
{
	struct sim_ctx *s = v;

	*fatal = false;
	return s->signal_at && s->t >= s->signal_at;
}

static u64 sim_now(void *v)
{
	struct sim_ctx *s = v;

	return s->t;
}

static int sim_coalesce_param(void *v)
{
	struct sim_ctx *s = v;

	return s->param_us;
}

static bool sim_sleep(void *v, u32 usec)
{
	struct sim_ctx *s = v;

	if (s->last_reaped_before_service != 0)
		s->slept_after_nonempty = true;
	if (s->stop_seen)
		s->slept_while_stopping = true;
	if (s->signal_at && s->t >= s->signal_at)
		s->slept_after_signal = true;
	s->sleep_calls++;
	s->last_sleep_us = usec;
	if (usec > s->max_sleep_us)
		s->max_sleep_us = usec;
	if (!s->min_sleep_us || usec < s->min_sleep_us)
		s->min_sleep_us = usec;
	/* Advance simulated time by usec (matching hrtimer wakeup). */
	s->t += (u64)usec * NS_PER_US;
	return true;
}

static void sim_coalesce_update(void *v, u32 active_us, u64 sleeps)
{
	struct sim_ctx *s = v;

	if (active_us > s->peak_active_us)
		s->peak_active_us = active_us;
	s->final_active_us = active_us;
	s->reported_sleeps = sleeps;
}

static const struct sdr_pump_ops sim_ops = {
	.next = sim_next,
	.stop = sim_stop,
	.service = sim_service,
	.interrupted = sim_interrupted,
	.now = sim_now,
	.coalesce_param = sim_coalesce_param,
	.sleep = sim_sleep,
	.coalesce_update = sim_coalesce_update,
};

static struct sim_ctx run_sim(u64 period_ns, u32 timeout_ms, int param_us,
			      u32 export_ifindex, u32 flags, u64 signal_ms,
			      u32 burst_count, struct w1700k_sdr_stream_rx *req_out)
{
	struct sim_ctx s;
	struct w1700k_sdr_stream_rx req;

	memset(&s, 0, sizeof(s));
	s.t = 1000 * NS_PER_MS;
	s.period_ns = period_ns;
	s.next_at = s.t;
	s.param_us = param_us;
	if (signal_ms)
		s.signal_at = s.t + signal_ms * NS_PER_MS;
	if (burst_count) {
		s.burst_at = s.t + 25 * NS_PER_MS;
		s.burst_count = burst_count;
	}

	memset(&req, 0, sizeof(req));
	req.timeout_ms = timeout_ms;
	req.flags = flags;
	req.slots = 1536;
	req.slice_bytes = 8192;
	req.export.ifindex = export_ifindex;
	req.stop_address = 0x0090f008;
	req.stop_value = 0x504f5453;

	CHECK(sdr_pump_run(&sim_ops, &s, &req) == 0);
	CHECK(!s.slept_after_nonempty);
	CHECK(!s.slept_while_stopping);
	CHECK(!s.slept_after_signal);
	CHECK(s.final_active_us == 0);
	CHECK(s.reported_sleeps == s.sleep_calls);
	if (req_out)
		*req_out = req;
	return s;
}

static void test_pump_simulations(void)
{
	struct w1700k_sdr_stream_rx req;
	struct sim_ctx s;

	/* 1. 320 Msps (6.4 us/slice): MUST stay 0 us pure poll (0 sleeps). */
	s = run_sim(6400, 40, SDR_PUMP_COALESCE_AUTO, 0, 0, 0, 0, &req);
	CHECK(s.peak_active_us == 0);
	CHECK(s.sleep_calls == 0);
	CHECK(req.buffers >= 6000);

	/* 2. UDP export at 160 Msps: MUST stay 0 us pure poll (0 sleeps). */
	s = run_sim(12800, 40, SDR_PUMP_COALESCE_AUTO, 2, 0, 0, 0, &req);
	CHECK(s.peak_active_us == 0);
	CHECK(s.sleep_calls == 0);

	/* 3. UDP export at 40 Msps even with explicit param=100: MUST stay 0 us. */
	s = run_sim(51200, 40, 100, 2, 0, 0, 0, &req);
	CHECK(s.peak_active_us == 0);
	CHECK(s.sleep_calls == 0);

	/* 4. 160 Msps local RX: adapts to 50 us, ring fill < 0.5% (< 8 of 1536). */
	s = run_sim(12800, 60, SDR_PUMP_COALESCE_AUTO, 0, 0, 0, 0, &req);
	CHECK(s.peak_active_us == 50);
	CHECK(s.min_sleep_us == 50 && s.max_sleep_us == 50);
	CHECK(s.sleep_calls > 500);
	CHECK(req.max_backlog < 8); /* 8 / 1536 = 0.52%, actual 4..5 = 0.26..0.33% */
	CHECK((req.max_backlog * 1000U) / 1536U < 5U);

	/* 5. 80 Msps local RX: adapts to 100 us, ring fill < 0.5%. */
	s = run_sim(25600, 60, SDR_PUMP_COALESCE_AUTO, 0, 0, 0, 0, &req);
	CHECK(s.peak_active_us == 100);
	CHECK(s.min_sleep_us == 100 && s.max_sleep_us == 100);
	CHECK(s.sleep_calls > 300);
	CHECK((req.max_backlog * 1000U) / 1536U < 5U);

	/* 6. 40 Msps local RX: adapts to 100 us, ring fill < 0.5%. */
	s = run_sim(51200, 60, SDR_PUMP_COALESCE_AUTO, 0, 0, 0, 0, &req);
	CHECK(s.peak_active_us == 100);
	CHECK(s.min_sleep_us == 100 && s.max_sleep_us == 100);
	CHECK(s.sleep_calls > 300);
	CHECK((req.max_backlog * 1000U) / 1536U < 5U);

	/* 7. Explicit param 0 disables coalescing at 40 Msps. */
	s = run_sim(51200, 40, 0, 0, 0, 0, 0, &req);
	CHECK(s.peak_active_us == 0);
	CHECK(s.sleep_calls == 0);

	/* 8. Per-stream W1700K_SDR_STREAM_NO_COALESCE flag disables coalescing. */
	s = run_sim(51200, 40, SDR_PUMP_COALESCE_AUTO, 0,
		    W1700K_SDR_STREAM_NO_COALESCE, 0, 0, &req);
	CHECK(s.peak_active_us == 0);
	CHECK(s.sleep_calls == 0);

	/* 9. Explicit param > 500 us is clamped to 500 us (fill < 3% at 160 Msps). */
	s = run_sim(12800, 60, 2000, 0, 0, 0, 0, &req);
	CHECK(s.peak_active_us == 500);
	CHECK(s.min_sleep_us == 500 && s.max_sleep_us == 500);
	CHECK(s.sleep_calls > 50);
	CHECK((req.max_backlog * 1000U) / 1536U < 30U);

	/* 10. Signal wake: stops sleeping immediately once signal fires. */
	s = run_sim(12800, 200, SDR_PUMP_COALESCE_AUTO, 0, 0, 35, 0, &req);
	CHECK(s.peak_active_us == 50);
	CHECK(s.sleep_calls > 100);
	CHECK(!s.slept_after_signal);
	CHECK(!s.slept_while_stopping);

	/* 11. High-backlog burst injection: ring accounts backlog and recovers cleanly. */
	s = run_sim(12800, 60, SDR_PUMP_COALESCE_AUTO, 0, 0, 0, 220, &req);
	CHECK(req.max_backlog >= 220);
	CHECK(s.sleep_calls > 100);
}

int main(void)
{
	test_policy_matrix();
	test_sweep_gating_and_backlog();
	test_pump_simulations();
	printf("pump_coalesce_check: %lu checks passed\n", checks);
	return 0;
}
