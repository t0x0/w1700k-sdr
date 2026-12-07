/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Adaptive idle coalescing policy for the w1700k_sdr stream pump.
 *
 * Pure C header shared by kernel/w1700k_sdr/pump.c, pci.c, and host unit
 * tests. Zero-copy UDP export and >= 320 Msps streams always stay at 0 us
 * (legacy pure poll) so 10 GbE line-rate integrity is untouched.
 */
#ifndef W1700K_SDR_PUMP_COALESCE_H
#define W1700K_SDR_PUMP_COALESCE_H

#ifdef __KERNEL__
#include <linux/math64.h>
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stdint.h>
#endif

#define SDR_PUMP_COALESCE_AUTO			(-1)
#define SDR_PUMP_COALESCE_MAX_US		500U
#define SDR_PUMP_COALESCE_SLACK_US		25U
#define SDR_PUMP_COALESCE_160M_US		50U
#define SDR_PUMP_COALESCE_LOW_US		100U
/* Midpoint thresholds between nominal 40/80, 160, and 320 Msps rates. */
#define SDR_PUMP_COALESCE_MID_MSPS		120U
#define SDR_PUMP_COALESCE_DISABLE_MSPS		240U
#define SDR_PUMP_COALESCE_WINDOW_NS		10000000ULL	/* 10 ms */
#define SDR_PUMP_COALESCE_IDLE_RESET_NS		100000000ULL	/* 100 ms */
#define SDR_PUMP_COALESCE_MIN_SLICES		16U
#define SDR_PUMP_COALESCE_DEFAULT_SLOTS		1536U
#define SDR_PUMP_COALESCE_DEFAULT_SLICE_BYTES	8192U
#define SDR_PUMP_COALESCE_BACKLOG_DIV		8U		/* 12.5% of ring */
#define SDR_PUMP_COALESCE_BACKLOG_MIN		8U

#define SDR_PUMP_COALESCE_U32_MAX		(~(uint32_t)0)
#define SDR_PUMP_COALESCE_U64_MAX		(~(uint64_t)0)

struct sdr_pump_coalesce {
	int param_us;			/* <0 auto, 0 off, 1..500 explicit cap */
	bool export_active;		/* zero-copy UDP export active */
	bool no_coalesce;		/* per-stream W1700K_SDR_STREAM_NO_COALESCE */
	uint32_t slots;			/* WFDMA0 RX0 descriptor count */
	uint32_t slice_bytes;		/* full slice size in bytes (8192) */
	uint32_t backlog_limit;		/* max prior sweep backlog allowed to sleep */
	uint32_t last_backlog;		/* completions reaped in most recent burst */
	uint32_t rate_msps;		/* estimated aggregate rate (Msps), 0=warmup */
	uint32_t active_us;		/* effective idle sleep target (us) */
	uint64_t win_start_ns;		/* start timestamp of rolling rate window */
	uint64_t win_start_buffers;	/* completion count at window start */
	uint64_t sleeps;		/* coalesced sleeps performed in this run */
};

static inline uint64_t sdr_pump_div64_u64(uint64_t dividend, uint64_t divisor)
{
#ifdef __KERNEL__
	return div64_u64(dividend, divisor);
#else
	return dividend / divisor;
#endif
}

/*
 * Compute the effective coalescing sleep duration in microseconds.
 *
 * Hard invariants:
 * - Zero-copy UDP export or per-stream NO_COALESCE always returns 0 us.
 * - Explicit param_us == 0 disables coalescing (0 us).
 * - Unknown startup rate (0) or >= 240 Msps (all 320 Msps / 2x160 Msps)
 *   always returns 0 us, even when an explicit positive param_us is set.
 * - Positive param_us is clamped to <= 500 us (< 3% ring fill at 160 Msps).
 * - Adaptive (< 0): 50 us for 160 Msps (> 120 Msps), 100 us for <= 120 Msps.
 */
static inline uint32_t sdr_pump_coalesce_target_us(int param_us,
						   bool export_active,
						   bool no_coalesce,
						   uint32_t rate_msps)
{
	if (export_active || no_coalesce || param_us == 0)
		return 0;
	if (rate_msps == 0 || rate_msps >= SDR_PUMP_COALESCE_DISABLE_MSPS)
		return 0;
	if (param_us > 0) {
		uint32_t cap = (uint32_t)param_us;

		return cap > SDR_PUMP_COALESCE_MAX_US ?
		       SDR_PUMP_COALESCE_MAX_US : cap;
	}
	return rate_msps > SDR_PUMP_COALESCE_MID_MSPS ?
	       SDR_PUMP_COALESCE_160M_US : SDR_PUMP_COALESCE_LOW_US;
}

/*
 * Estimate descriptor ring fill in permille (tenths of a percent; 5 == 0.5%,
 * 30 == 3.0%), rounded up, for a sleep of `us` microseconds at `rate_msps`.
 */
static inline uint32_t sdr_pump_coalesce_fill_permille(uint32_t us,
						       uint32_t rate_msps,
						       uint32_t slots,
						       uint32_t slice_bytes)
{
	uint64_t samples_per_slice, denom, num;

	if (!us || !rate_msps)
		return 0;
	if (!slots)
		slots = SDR_PUMP_COALESCE_DEFAULT_SLOTS;
	if (slice_bytes < 4U)
		slice_bytes = SDR_PUMP_COALESCE_DEFAULT_SLICE_BYTES;
	samples_per_slice = slice_bytes / 4U;
	denom = samples_per_slice * (uint64_t)slots;
	num = (uint64_t)rate_msps * (uint64_t)us * 1000ULL;
	return (uint32_t)sdr_pump_div64_u64(num + denom - 1ULL, denom);
}

static inline void sdr_pump_coalesce_init(struct sdr_pump_coalesce *c,
					  int param_us,
					  bool export_active,
					  bool no_coalesce,
					  uint32_t slots,
					  uint32_t slice_bytes)
{
	uint32_t limit;

	c->param_us = param_us;
	c->export_active = export_active;
	c->no_coalesce = no_coalesce;
	c->slots = slots ? slots : SDR_PUMP_COALESCE_DEFAULT_SLOTS;
	c->slice_bytes = slice_bytes >= 4U ?
			 slice_bytes : SDR_PUMP_COALESCE_DEFAULT_SLICE_BYTES;
	limit = c->slots / SDR_PUMP_COALESCE_BACKLOG_DIV;
	c->backlog_limit = limit >= SDR_PUMP_COALESCE_BACKLOG_MIN ?
			   limit : SDR_PUMP_COALESCE_BACKLOG_MIN;
	c->last_backlog = 0;
	c->rate_msps = 0;
	c->active_us = 0;
	c->win_start_ns = 0;
	c->win_start_buffers = 0;
	c->sleeps = 0;
}

static inline void sdr_pump_coalesce_set_param(struct sdr_pump_coalesce *c,
					       int param_us)
{
	if (c->param_us == param_us)
		return;
	c->param_us = param_us;
	if (param_us == 0) {
		c->win_start_ns = 0;
		c->win_start_buffers = 0;
		c->rate_msps = 0;
		c->active_us = 0;
		return;
	}
	c->active_us = sdr_pump_coalesce_target_us(c->param_us,
						   c->export_active,
						   c->no_coalesce,
						   c->rate_msps);
}

/*
 * Feed monotonic timestamp and cumulative completion count into the rolling
 * 10 ms rate estimator and refresh `c->active_us`.
 */
static inline void sdr_pump_coalesce_sample(struct sdr_pump_coalesce *c,
					    uint64_t now_ns,
					    uint64_t buffers)
{
	uint64_t dt_ns, dbuf, samples_per_slice, scaled;
	uint32_t rate_msps;

	if (c->export_active || c->no_coalesce || c->param_us == 0) {
		c->win_start_ns = 0;
		c->win_start_buffers = 0;
		c->rate_msps = 0;
		c->active_us = 0;
		return;
	}
	if (!buffers) {
		c->win_start_ns = 0;
		c->win_start_buffers = 0;
		c->rate_msps = 0;
		c->active_us = 0;
		return;
	}
	if (!c->win_start_ns) {
		c->win_start_ns = now_ns;
		c->win_start_buffers = buffers;
		return;
	}
	if (now_ns <= c->win_start_ns)
		return;
	dt_ns = now_ns - c->win_start_ns;
	if (dt_ns < SDR_PUMP_COALESCE_WINDOW_NS)
		return;
	dbuf = buffers >= c->win_start_buffers ? buffers - c->win_start_buffers : 0;
	if (dbuf < SDR_PUMP_COALESCE_MIN_SLICES) {
		if (dt_ns >= SDR_PUMP_COALESCE_IDLE_RESET_NS) {
			c->win_start_ns = now_ns;
			c->win_start_buffers = buffers;
		}
		return;
	}
	samples_per_slice = c->slice_bytes / 4U;
	if (dbuf > (SDR_PUMP_COALESCE_U64_MAX / samples_per_slice)) {
		rate_msps = SDR_PUMP_COALESCE_U32_MAX;
	} else {
		scaled = dbuf * samples_per_slice;
		if (scaled > (SDR_PUMP_COALESCE_U64_MAX - dt_ns / 2ULL) / 1000ULL) {
			rate_msps = SDR_PUMP_COALESCE_U32_MAX;
		} else {
			uint64_t est = sdr_pump_div64_u64(scaled * 1000ULL + dt_ns / 2ULL,
							  dt_ns);

			rate_msps = est > SDR_PUMP_COALESCE_U32_MAX ?
				    SDR_PUMP_COALESCE_U32_MAX : (uint32_t)est;
			if (!rate_msps)
				rate_msps = 1U;
		}
	}
	c->rate_msps = rate_msps;
	c->active_us = sdr_pump_coalesce_target_us(c->param_us,
						   c->export_active,
						   c->no_coalesce,
						   c->rate_msps);
	c->win_start_ns = now_ns;
	c->win_start_buffers = buffers;
}

/* Pure query: would this empty sweep sleep, and for how long (us)? */
static inline uint32_t sdr_pump_coalesce_sleep_us(
	const struct sdr_pump_coalesce *c,
	uint32_t reaped_this_sweep,
	bool stopping,
	bool interrupted)
{
	if (!c->active_us || reaped_this_sweep || stopping || interrupted)
		return 0;
	if (c->last_backlog >= c->backlog_limit)
		return 0;
	return c->active_us;
}

/*
 * Account a finished sweep (ending in -EAGAIN) and return the sleep duration
 * in microseconds (0 = stay in pure poll).
 */
static inline uint32_t sdr_pump_coalesce_sweep(struct sdr_pump_coalesce *c,
					       uint32_t reaped_this_sweep,
					       bool stopping,
					       bool interrupted)
{
	if (reaped_this_sweep) {
		c->last_backlog = reaped_this_sweep;
		return 0;
	}
	if (stopping || interrupted || !c->active_us)
		return 0;
	if (c->last_backlog >= c->backlog_limit) {
		c->last_backlog >>= 1;
		return 0;
	}
	return c->active_us;
}

#endif
