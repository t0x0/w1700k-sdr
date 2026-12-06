// SPDX-License-Identifier: MIT
/* C11 unit tests for T0-02: ESB OOB-safe adaptive 320->160 MHz filter,
 * ESB_BAND_MODE (wide|ism|oob|sweep160), --follow in-band narrowing,
 * sweep160 dwell/LO schedule, and live OOB vs in-band clip classification. */
#define _GNU_SOURCE
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esb.h"

static uint32_t pack14_i16(int vi, int vq)
{
	if (vi > 8191) vi = 8191;
	else if (vi < -8192) vi = -8192;
	if (vq > 8191) vq = 8191;
	else if (vq < -8192) vq = -8192;
	return (((uint32_t)vi & 0x3fffu) << 16) | ((uint32_t)vq & 0x3fffu);
}

static void test_band_mode_parse_and_profiles(void)
{
	enum esb_band_mode m = ESB_BAND_OOB;
	struct esb_band_profile p;

	assert(esb_band_mode_parse("wide", &m) == 0 && m == ESB_BAND_WIDE);
	assert(esb_band_mode_parse("WIDE", &m) == 0 && m == ESB_BAND_WIDE);
	assert(esb_band_mode_parse("ism", &m) == 0 && m == ESB_BAND_ISM);
	assert(esb_band_mode_parse("oob", &m) == 0 && m == ESB_BAND_OOB);
	assert(esb_band_mode_parse("sweep160", &m) == 0 && m == ESB_BAND_SWEEP160);
	assert(esb_band_mode_parse("SWEEP160", &m) == 0 && m == ESB_BAND_SWEEP160);
	assert(esb_band_mode_parse("", &m) == -1);
	assert(esb_band_mode_parse(NULL, &m) == -1);
	assert(esb_band_mode_parse("narrow", &m) == -1);
	assert(esb_band_mode_parse("wide;rm", &m) == -1);

	assert(strcmp(esb_band_mode_name(ESB_BAND_WIDE), "wide") == 0);
	assert(strcmp(esb_band_mode_name(ESB_BAND_ISM), "ism") == 0);
	assert(strcmp(esb_band_mode_name(ESB_BAND_OOB), "oob") == 0);
	assert(strcmp(esb_band_mode_name(ESB_BAND_SWEEP160), "sweep160") == 0);

	/* Non-negotiable default: wide MUST preserve LO=2462.5 MHz & RF_FILTER=320 MHz. */
	esb_band_profile_for(ESB_BAND_WIDE, 0, &p);
	assert(fabs(p.lo_hz - 2462.5e6) < 1.0);
	assert(p.filter_mhz == 320);
	assert(p.ch_min == 0 && p.ch_max == 125 && p.ch_strict == 0);

	esb_band_profile_for(ESB_BAND_ISM, 0, &p);
	assert(fabs(p.lo_hz - 2442.5e6) < 1.0);
	assert(p.filter_mhz == 160);
	assert(p.ch_min == 0 && p.ch_max == 83 && p.ch_strict == 0);

	esb_band_profile_for(ESB_BAND_OOB, 0, &p);
	assert(fabs(p.lo_hz - 2505.0e6) < 1.0);
	assert(p.filter_mhz == 80);
	assert(p.ch_min == 84 && p.ch_max == 125 && p.ch_strict == 0);

	esb_band_profile_for(ESB_BAND_SWEEP160, 0, &p);
	assert(fabs(p.lo_hz - 2425.0e6) < 1.0);
	assert(p.filter_mhz == 160);
	assert(p.ch_min == 0 && p.ch_max == 70 && p.ch_strict == 1);

	esb_band_profile_for(ESB_BAND_SWEEP160, 1, &p);
	assert(fabs(p.lo_hz - 2495.0e6) < 1.0);
	assert(p.filter_mhz == 160);
	assert(p.ch_min == 50 && p.ch_max == 125 && p.ch_strict == 1);
}

static void test_wide_default_preserved_and_clip_hysteresis(void)
{
	struct esb_band_ctrl c;
	struct esb_band_action act;
	struct esb_band_sample s;

	esb_band_ctrl_init(&c, ESB_BAND_WIDE, 0.0, 0, 1, 0);
	assert(c.active_filter_mhz == 320);
	assert(fabs(c.active_lo_hz - 2462.5e6) < 1.0);
	assert(c.filter_reason == ESB_FILTER_STATIC);

	/* 1. Unclipped discovery stays at 320 MHz indefinitely. */
	memset(&s, 0, sizeof(s));
	s.dt_ms = 1000;
	s.clip_window_ms = 1000;
	s.peak = 2500;
	for (int i = 0; i < 10; i++) {
		esb_band_ctrl_step(&c, &s, &act);
		assert(act.set_filter == 0 && act.hold_gain == 0);
		assert(c.active_filter_mhz == 320);
	}

	/* 2. Pure IN-BAND saturation (clips=2000, oob_clips=0) must NOT trigger 320->160. */
	s.peak = 8191;
	s.clips = 2000;
	s.oob_clips = 0;
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 0 && act.hold_gain == 0);
	assert(c.active_filter_mhz == 320);
	assert(c.clip_narrowed == 0);

	/* 3. Proven OOB clipping (peak>=7800, oob_clips>=1000, >=50% OOB) triggers 320->160 AND holds gain! */
	s.peak = 8100;
	s.clips = 1800;
	s.oob_clips = 1600;
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 160);
	assert(act.hold_gain == 1);
	assert(c.active_filter_mhz == 160);
	assert(c.filter_reason == ESB_FILTER_CLIP);
	assert(c.clip_steps == 1);

	/* 4. Recovery hysteresis: if rung > 0, stay at 160 even when quiet. */
	memset(&s, 0, sizeof(s));
	s.dt_ms = 1000;
	s.clip_window_ms = 1000;
	s.rung = 1;
	for (int i = 0; i < 12; i++) {
		esb_band_ctrl_step(&c, &s, &act);
		assert(act.set_filter == 0);
		assert(c.active_filter_mhz == 160);
	}

	/* 5. At rung == 0, hot looks reset quiet timer; need 8 full quiet seconds to revert. */
	s.rung = 0;
	for (int i = 0; i < 7; i++) {
		esb_band_ctrl_step(&c, &s, &act);
		assert(act.set_filter == 0);
		assert(c.active_filter_mhz == 160);
	}
	s.hots = ESB_ADAPT_HOT_LOOKS_UP;
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 0 && c.clip_quiet_ms == 0);

	s.hots = 0;
	for (int i = 0; i < 7; i++) {
		esb_band_ctrl_step(&c, &s, &act);
		assert(act.set_filter == 0 && c.active_filter_mhz == 160);
	}
	/* 8th quiet second reverts 160->320! */
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 320);
	assert(c.active_filter_mhz == 320);
	assert(c.filter_reason == ESB_FILTER_STATIC);

	/* 6. Anti-flap backoff: immediate re-clip within 5 s doubles recover_hold_ms (8s -> 16s). */
	s.peak = 8191;
	s.clips = 1500;
	s.oob_clips = 1500;
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 160 && act.hold_gain == 1);
	assert(c.recover_hold_ms == 16000);

	/* 8 quiet seconds is no longer enough; need 16 quiet seconds now. */
	s.peak = 500;
	s.clips = 0;
	s.oob_clips = 0;
	for (int i = 0; i < 15; i++) {
		esb_band_ctrl_step(&c, &s, &act);
		assert(act.set_filter == 0 && c.active_filter_mhz == 160);
	}
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 320);

	/* 7. Clean 320 MHz for 15 s resets backoff back to 8000 ms. */
	for (int i = 0; i < 15; i++)
		esb_band_ctrl_step(&c, &s, &act);
	assert(c.recover_hold_ms == ESB_ADAPT_RECOVER_MIN_MS);
}

static void test_follow_inband_narrowing_and_oob_protection(void)
{
	struct esb_band_ctrl c;
	struct esb_band_action act;
	struct esb_band_sample s;

	esb_band_ctrl_init(&c, ESB_BAND_WIDE, 0.0, 0, 1, 0);

	/* Tracked channels ch 40 (2440 MHz, -22.5 MHz) and ch 80 (2480 MHz, +17.5 MHz):
	 * both within +-40 MHz of 2462.5 MHz -> narrows 320->160 MHz. */
	memset(&s, 0, sizeof(s));
	s.dt_ms = 50;
	s.follow_tracking = 1;
	s.follow_lo = 1ull << 40;
	s.follow_hi = 1ull << (80 - 64);
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 160);
	assert(c.active_filter_mhz == 160 && c.filter_reason == ESB_FILTER_FOLLOW);

	/* Periodic full-band discovery window (follow_tracking=0) reverts to 320 MHz immediately. */
	s.follow_tracking = 0;
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 320);
	assert(c.active_filter_mhz == 320 && c.filter_reason == ESB_FILTER_STATIC);

	/* Edge channel ch 23 (2423 MHz, -39.5 MHz) & ch 102 (2502 MHz, +39.5 MHz): still <= 40 MHz -> 160 MHz. */
	s.follow_tracking = 1;
	s.follow_lo = 1ull << 23;
	s.follow_hi = 1ull << (102 - 64);
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 160);

	/* Above-ISM OOB camera on ch 105 (2505 MHz, +42.5 MHz > 40 MHz): MUST stay/revert to 320 MHz! */
	s.follow_hi |= 1ull << (105 - 64);
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 320);
	assert(c.active_filter_mhz == 320);

	/* Low channel ch 22 (2422 MHz, -40.5 MHz > 40 MHz): MUST stay at 320 MHz! */
	s.follow_lo = 1ull << 22;
	s.follow_hi = 0;
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 0 && c.active_filter_mhz == 320);

	/* Manual filter lock (e.g. 40 MHz) disables adaptive stepping until 320 MHz restored. */
	esb_band_ctrl_set_filter(&c, 40, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 40);
	s.follow_lo = 1ull << 50;
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 0 && c.active_filter_mhz == 40);

	/* Restoring 320 MHz re-enables adaptive follow narrowing cleanly. */
	esb_band_ctrl_set_filter(&c, 320, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 320);
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 160);

	/* Disabling adaptive_filter reverts 160->320 immediately. */
	esb_band_ctrl_set_adaptive(&c, 0, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 320);
	assert(c.active_filter_mhz == 320);
}

static void test_sweep160_schedule_and_follow_hold(void)
{
	struct esb_band_ctrl c;
	struct esb_band_action act;
	struct esb_band_sample s;

	esb_band_ctrl_init(&c, ESB_BAND_SWEEP160, 0.0, 0, 1, 300);
	assert(c.sweep_dwell == 0);
	assert(fabs(c.active_lo_hz - 2425.0e6) < 1.0);
	assert(c.active_filter_mhz == 160);
	assert(c.active_ch_min == 0 && c.active_ch_max == 70);

	memset(&s, 0, sizeof(s));
	s.dt_ms = 100;
	/* 100 ms, 200 ms -> stay on Dwell A */
	esb_band_ctrl_step(&c, &s, &act);
	assert(!act.set_lo && c.sweep_dwell == 0);
	esb_band_ctrl_step(&c, &s, &act);
	assert(!act.set_lo && c.sweep_dwell == 0);

	/* 300 ms -> switch to Dwell B (2495 MHz, ch 50..125) */
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_lo && fabs(act.lo_hz - 2495.0e6) < 1.0);
	assert(act.ch_min == 50 && act.ch_max == 125 && act.ch_strict == 1);
	assert(c.sweep_dwell == 1);

	/* 300 ms later -> switch back to Dwell A (2425 MHz, ch 0..70) */
	for (int i = 0; i < 3; i++)
		esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_lo && fabs(act.lo_hz - 2425.0e6) < 1.0);
	assert(c.sweep_dwell == 0);

	/* --follow locked onto above-ISM ch 100 (fits Dwell B only): switches & holds Dwell B! */
	s.follow_tracking = 1;
	s.follow_lo = 0;
	s.follow_hi = 1ull << (100 - 64);
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_lo && c.sweep_dwell == 1 && fabs(act.lo_hz - 2495.0e6) < 1.0);
	for (int i = 0; i < 10; i++) {
		esb_band_ctrl_step(&c, &s, &act);
		assert(!act.set_lo && c.sweep_dwell == 1);
	}

	/* --follow locked onto overlap ch 60 (fits both Dwell A and B): stays put with zero retunes. */
	s.follow_lo = 1ull << 60;
	s.follow_hi = 0;
	for (int i = 0; i < 10; i++) {
		esb_band_ctrl_step(&c, &s, &act);
		assert(!act.set_lo && c.sweep_dwell == 1);
	}

	/* --follow locked onto both ch 10 and ch 110 (spans both halves): alternates dwells! */
	s.follow_lo = 1ull << 10;
	s.follow_hi = 1ull << (110 - 64);
	esb_band_ctrl_step(&c, &s, &act);
	assert(act.set_lo && c.sweep_dwell == 0);

	/* Runtime mode switch back to wide restores LO=2462.5 MHz, 320 MHz, ch 0..125. */
	esb_band_ctrl_set_mode(&c, ESB_BAND_WIDE, 0, &act);
	assert(act.set_filter == 1 && act.filter_mhz == 320);
	assert(act.set_lo == 1 && fabs(act.lo_hz - 2462.5e6) < 1.0);
	assert(act.ch_min == 0 && act.ch_max == 125 && act.ch_strict == 0);
}

static void noop_burst(void *ctx, const struct esb_burst *b)
{
	double *last_lo = ctx;

	if (last_lo)
		*last_lo = b->lo_hz;
}

static void test_detector_oob_vs_inband_clips_and_retune(void)
{
	const double fs = 160e6;
	const double lo = 2462.5e6;
	struct esb_detect_cfg cfg = {
		.fs = fs,
		.lo_hz = lo,
		.open_db = 10.0f,
		.strong_db = 14.0f,
		.max_us = 1600.0,
		.dual_rx = 0,
	};
	double seen_lo = 0.0;
	struct esb_detect *d = esb_detect_new(&cfg, noop_burst, &seen_lo);

	assert(d != NULL);
	uint32_t *slice = malloc(ESB_SLICE_SAMPLES * sizeof(uint32_t));

	assert(slice != NULL);
	int stride = esb_detect_stride(d);

	/* Feed 10 looks of a full-scale OUT-OF-BAND tone at 2536.0 MHz (+73.5 MHz from LO, outside 2400..2525 MHz). */
	double f_oob = 2536.0e6 - lo;

	for (int k = 0; k < 10; k++) {
		uint64_t seq = (uint64_t)k * (uint64_t)stride;

		for (int i = 0; i < ESB_SLICE_SAMPLES; i++) {
			double ph = 2.0 * M_PI * f_oob * (double)i / fs;
			int vi = (int)lrint(8150.0 * cos(ph));
			int vq = (int)lrint(8150.0 * sin(ph));

			slice[i] = pack14_i16(vi, vq);
		}
		esb_detect_slice(d, seq, slice);
	}
	int clips_oob = esb_detect_take_clips(d);
	int oob_only = esb_detect_take_oob_clips(d);

	assert(clips_oob == 10);
	assert(oob_only == 10);

	/* Feed 10 looks of a full-scale IN-BAND tone at 2440.0 MHz (ch 40, inside 2400..2525 MHz). */
	double f_in = 2440.0e6 - lo;

	for (int k = 10; k < 20; k++) {
		uint64_t seq = (uint64_t)k * (uint64_t)stride;

		for (int i = 0; i < ESB_SLICE_SAMPLES; i++) {
			double ph = 2.0 * M_PI * f_in * (double)i / fs;
			int vi = (int)lrint(8150.0 * cos(ph));
			int vq = (int)lrint(8150.0 * sin(ph));

			slice[i] = pack14_i16(vi, vq);
		}
		esb_detect_slice(d, seq, slice);
	}
	int clips_in = esb_detect_take_clips(d);
	int oob_in = esb_detect_take_oob_clips(d);

	assert(clips_in == 10);
	assert(oob_in == 0);

	/* Live LO retune to sweep160 Dwell B (2495 MHz, ch 50..125) and back to Dwell A (2425 MHz, ch 0..70). */
	esb_detect_set_lo(d, ESB_LO_SWEEP_B_HZ, ESB_SWEEP_B_CH_MIN, ESB_SWEEP_B_CH_MAX, 1);
	assert(esb_detect_floor(d, 10) == 0.0f);
	esb_detect_set_lo(d, ESB_LO_SWEEP_A_HZ, ESB_SWEEP_A_CH_MIN, ESB_SWEEP_A_CH_MAX, 1);
	assert(esb_detect_floor(d, 110) == 0.0f);

	/* DDC live LO switch (verifies NCO cache invalidation & zero ASAN leaks). */
	uint64_t comp = 1;
	uint32_t ctrl[1] = { (uint32_t)ESB_SLICE_BYTES << 16 };
	struct esb_ring_view view = {
		.completed = &comp, .ctrl = ctrl, .slices = (const uint8_t *)slice,
		.n_slices = 1, .slots = 0, .final = 1, .dual_rx = 0,
	};
	struct esb_ddc *ddc = esb_ddc_new(&view, fs, ESB_LO_WIDE_HZ);

	assert(ddc != NULL);
	esb_ddc_set_lo(ddc, ESB_LO_SWEEP_A_HZ);
	esb_ddc_set_lo(ddc, ESB_LO_SWEEP_B_HZ);
	esb_ddc_set_lo(ddc, ESB_LO_WIDE_HZ);
	esb_ddc_free(ddc);

	free(slice);
	esb_detect_free(d);
}

int main(void)
{
	test_band_mode_parse_and_profiles();
	test_wide_default_preserved_and_clip_hysteresis();
	test_follow_inband_narrowing_and_oob_protection();
	test_sweep160_schedule_and_follow_hold();
	test_detector_oob_vs_inband_clips_and_retune();
	puts("esb_band_check: ALL PASS");
	return 0;
}
