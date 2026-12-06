// SPDX-License-Identifier: MIT
/* OOB-safe adaptive 320->160 MHz filter policy, ESB_BAND_MODE profiles,
 * --follow in-band narrowing, and sweep160 2-dwell LO scheduler (esb.h).
 *
 * Non-negotiable RF invariant:
 *   ESB_BAND_WIDE (default) keeps RF_FILTER=320 MHz whenever unclipped and
 *   discovering so out-of-band ESB/ESB-Video channels (2484..2525 MHz and
 *   <2400 MHz) suffer zero analog skirt attenuation. Narrowing to 160 MHz in
 *   wide mode occurs ONLY when:
 *     (a) wideband ADC clipping is proven out-of-band (in-band FFT bins
 *         unsaturated), stepping 320->160 MHz BEFORE dropping LNA and
 *         auto-reverting with quiet hysteresis + anti-flap backoff, OR
 *     (b) --follow is actively locked onto channels all within +-40 MHz of LO
 *         (<-0.7 dB ripple), reverting to 320 MHz during full-band discovery.
 */
#include <math.h>
#include <string.h>
#include <strings.h>

#include "esb.h"

int esb_band_mode_parse(const char *s, enum esb_band_mode *out)
{
	if (!s || !*s || !out)
		return -1;
	if (!strcasecmp(s, "wide")) {
		*out = ESB_BAND_WIDE;
		return 0;
	}
	if (!strcasecmp(s, "ism")) {
		*out = ESB_BAND_ISM;
		return 0;
	}
	if (!strcasecmp(s, "oob")) {
		*out = ESB_BAND_OOB;
		return 0;
	}
	if (!strcasecmp(s, "sweep160")) {
		*out = ESB_BAND_SWEEP160;
		return 0;
	}
	return -1;
}

const char *esb_band_mode_name(enum esb_band_mode m)
{
	switch (m) {
	case ESB_BAND_WIDE:     return "wide";
	case ESB_BAND_ISM:      return "ism";
	case ESB_BAND_OOB:      return "oob";
	case ESB_BAND_SWEEP160: return "sweep160";
	}
	return "wide";
}

const char *esb_filter_reason_name(enum esb_filter_reason r)
{
	switch (r) {
	case ESB_FILTER_STATIC:   return "static";
	case ESB_FILTER_CLIP:     return "clip";
	case ESB_FILTER_FOLLOW:   return "follow";
	case ESB_FILTER_SWEEP160: return "sweep160";
	}
	return "static";
}

void esb_band_profile_for(enum esb_band_mode m, int dwell, struct esb_band_profile *out)
{
	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	out->mode = m;
	switch (m) {
	case ESB_BAND_ISM:
		out->lo_hz = ESB_LO_ISM_HZ;
		out->filter_mhz = 160;
		out->ch_min = ESB_ISM_CH_MIN;
		out->ch_max = ESB_ISM_CH_MAX;
		out->ch_strict = 0;
		break;
	case ESB_BAND_OOB:
		out->lo_hz = ESB_LO_OOB_HZ;
		out->filter_mhz = 80;
		out->ch_min = ESB_OOB_CH_MIN;
		out->ch_max = ESB_OOB_CH_MAX;
		out->ch_strict = 0;
		break;
	case ESB_BAND_SWEEP160:
		out->filter_mhz = 160;
		out->ch_strict = 1;
		if (dwell == 0) {
			out->lo_hz = ESB_LO_SWEEP_A_HZ;
			out->ch_min = ESB_SWEEP_A_CH_MIN;
			out->ch_max = ESB_SWEEP_A_CH_MAX;
		} else {
			out->lo_hz = ESB_LO_SWEEP_B_HZ;
			out->ch_min = ESB_SWEEP_B_CH_MIN;
			out->ch_max = ESB_SWEEP_B_CH_MAX;
		}
		break;
	case ESB_BAND_WIDE:
	default:
		out->mode = ESB_BAND_WIDE;
		out->lo_hz = ESB_LO_WIDE_HZ;
		out->filter_mhz = 320;
		out->ch_min = 0;
		out->ch_max = ESB_NCHAN - 1;
		out->ch_strict = 0;
		break;
	}
}

double esb_mask_max_offset_hz(uint64_t lo, uint64_t hi, double lo_hz)
{
	double max_off = -1.0;

	for (int c = 0; c < ESB_NCHAN; c++) {
		int set = c < 64 ? (int)((lo >> c) & 1ull) : (int)((hi >> (c - 64)) & 1ull);

		if (!set)
			continue;
		double off = fabs(esb_channel_hz(c) - lo_hz);

		if (off > max_off)
			max_off = off;
	}
	return max_off;
}

int esb_mask_fits_range(uint64_t lo, uint64_t hi, int ch_min, int ch_max)
{
	int any = 0;

	for (int c = 0; c < ESB_NCHAN; c++) {
		int set = c < 64 ? (int)((lo >> c) & 1ull) : (int)((hi >> (c - 64)) & 1ull);

		if (!set)
			continue;
		any = 1;
		if (c < ch_min || c > ch_max)
			return 0;
	}
	return any;
}

static int clamp_dwell_ms(int ms)
{
	if (ms <= 0)
		return ESB_SWEEP_DWELL_DEFAULT_MS;
	if (ms < ESB_SWEEP_DWELL_MIN_MS)
		return ESB_SWEEP_DWELL_MIN_MS;
	if (ms > ESB_SWEEP_DWELL_MAX_MS)
		return ESB_SWEEP_DWELL_MAX_MS;
	return ms;
}

void esb_band_ctrl_init(struct esb_band_ctrl *c, enum esb_band_mode mode, double lo_hz,
			int filter_mhz, int adaptive_enabled, int sweep_dwell_ms)
{
	struct esb_band_profile prof;

	if (!c)
		return;
	memset(c, 0, sizeof(*c));
	esb_band_profile_for(mode, 0, &prof);
	c->mode = prof.mode;
	c->base_lo_hz = (lo_hz > 0.0) ? lo_hz : prof.lo_hz;
	c->base_filter_mhz = (filter_mhz > 0) ? filter_mhz : prof.filter_mhz;
	c->adaptive_enabled = adaptive_enabled ? 1 : 0;
	c->sweep_dwell_ms = clamp_dwell_ms(sweep_dwell_ms);

	c->active_filter_mhz = c->base_filter_mhz;
	c->active_lo_hz = (c->mode == ESB_BAND_SWEEP160) ? prof.lo_hz : c->base_lo_hz;
	c->active_ch_min = prof.ch_min;
	c->active_ch_max = prof.ch_max;
	c->active_ch_strict = prof.ch_strict;
	c->filter_reason = (c->mode == ESB_BAND_SWEEP160) ? ESB_FILTER_SWEEP160 : ESB_FILTER_STATIC;
	c->recover_hold_ms = ESB_ADAPT_RECOVER_MIN_MS;
	c->sweep_dwell = (c->mode == ESB_BAND_SWEEP160) ? 0 : -1;
	c->sweep_elapsed_ms = 0;
}

void esb_band_ctrl_set_mode(struct esb_band_ctrl *c, enum esb_band_mode mode,
			    int filter_mhz_override, struct esb_band_action *act)
{
	struct esb_band_profile prof;

	if (act)
		memset(act, 0, sizeof(*act));
	if (!c)
		return;
	esb_band_profile_for(mode, 0, &prof);

	int target_filter = (filter_mhz_override > 0) ? filter_mhz_override : prof.filter_mhz;
	double target_lo = prof.lo_hz;
	int prev_filter = c->active_filter_mhz;
	double prev_lo = c->active_lo_hz;
	int prev_min = c->active_ch_min;
	int prev_max = c->active_ch_max;
	int prev_strict = c->active_ch_strict;

	c->mode = prof.mode;
	c->base_lo_hz = target_lo;
	c->base_filter_mhz = target_filter;
	c->active_filter_mhz = target_filter;
	c->active_lo_hz = target_lo;
	c->active_ch_min = prof.ch_min;
	c->active_ch_max = prof.ch_max;
	c->active_ch_strict = prof.ch_strict;
	c->filter_reason = (c->mode == ESB_BAND_SWEEP160) ? ESB_FILTER_SWEEP160 : ESB_FILTER_STATIC;

	c->clip_narrowed = 0;
	c->follow_narrowed = 0;
	c->clip_quiet_ms = 0;
	c->recover_hold_ms = ESB_ADAPT_RECOVER_MIN_MS;
	c->wide_clean_ms = 0;
	c->reverted_recently_ms = 0;
	c->sweep_dwell = (c->mode == ESB_BAND_SWEEP160) ? 0 : -1;
	c->sweep_elapsed_ms = 0;

	if (act) {
		if (target_filter != prev_filter) {
			act->set_filter = 1;
			act->filter_mhz = target_filter;
		}
		if (fabs(target_lo - prev_lo) > 1.0 || prof.ch_min != prev_min ||
		    prof.ch_max != prev_max || prof.ch_strict != prev_strict) {
			act->set_lo = 1;
			act->lo_hz = target_lo;
			act->ch_min = prof.ch_min;
			act->ch_max = prof.ch_max;
			act->ch_strict = prof.ch_strict;
		}
	}
}

void esb_band_ctrl_set_filter(struct esb_band_ctrl *c, int filter_mhz, struct esb_band_action *act)
{
	if (act)
		memset(act, 0, sizeof(*act));
	if (!c || filter_mhz <= 0)
		return;
	c->base_filter_mhz = filter_mhz;
	c->active_filter_mhz = filter_mhz;
	c->clip_narrowed = 0;
	c->follow_narrowed = 0;
	c->clip_quiet_ms = 0;
	c->wide_clean_ms = 0;
	c->reverted_recently_ms = 0;
	c->filter_reason = (c->mode == ESB_BAND_SWEEP160) ? ESB_FILTER_SWEEP160 : ESB_FILTER_STATIC;
	if (act) {
		act->set_filter = 1;
		act->filter_mhz = filter_mhz;
	}
}

void esb_band_ctrl_set_adaptive(struct esb_band_ctrl *c, int enabled, struct esb_band_action *act)
{
	if (act)
		memset(act, 0, sizeof(*act));
	if (!c)
		return;
	c->adaptive_enabled = enabled ? 1 : 0;
	if (!c->adaptive_enabled && (c->clip_narrowed || c->follow_narrowed)) {
		c->clip_narrowed = 0;
		c->follow_narrowed = 0;
		c->clip_quiet_ms = 0;
		c->filter_reason = (c->mode == ESB_BAND_SWEEP160) ? ESB_FILTER_SWEEP160 : ESB_FILTER_STATIC;
		if (c->active_filter_mhz != c->base_filter_mhz) {
			c->active_filter_mhz = c->base_filter_mhz;
			if (act) {
				act->set_filter = 1;
				act->filter_mhz = c->base_filter_mhz;
			}
		}
	}
}

void esb_band_ctrl_step(struct esb_band_ctrl *c, const struct esb_band_sample *s,
			struct esb_band_action *act)
{
	if (act)
		memset(act, 0, sizeof(*act));
	if (!c || !s || !act)
		return;

	int dt_ms = s->dt_ms > 0 ? s->dt_ms : 0;

	/* ---- Mode 1: sweep160 2-dwell filtered wide sweep (LO=2425 / 2495 MHz @ 160 MHz) ---- */
	if (c->mode == ESB_BAND_SWEEP160) {
		if (c->sweep_dwell < 0)
			c->sweep_dwell = 0;
		c->sweep_elapsed_ms += dt_ms;

		int target_dwell = c->sweep_dwell;
		int held_half = 0;

		if (s->follow_tracking) {
			int fits_a = esb_mask_fits_range(s->follow_lo, s->follow_hi,
							 ESB_SWEEP_A_CH_MIN, ESB_SWEEP_A_CH_MAX);
			int fits_b = esb_mask_fits_range(s->follow_lo, s->follow_hi,
							 ESB_SWEEP_B_CH_MIN, ESB_SWEEP_B_CH_MAX);

			if (fits_a && fits_b) {
				/* Tracked channels sit inside the 2450..2470 MHz overlap: stay put. */
				held_half = 1;
			} else if (fits_a) {
				target_dwell = 0;
				held_half = 1;
			} else if (fits_b) {
				target_dwell = 1;
				held_half = 1;
			}
		}
		if (!held_half && c->sweep_elapsed_ms >= c->sweep_dwell_ms)
			target_dwell = 1 - c->sweep_dwell;

		if (target_dwell != c->sweep_dwell) {
			struct esb_band_profile prof;

			c->sweep_dwell = target_dwell;
			c->sweep_elapsed_ms = 0;
			esb_band_profile_for(ESB_BAND_SWEEP160, target_dwell, &prof);
			c->active_lo_hz = prof.lo_hz;
			c->active_ch_min = prof.ch_min;
			c->active_ch_max = prof.ch_max;
			c->active_ch_strict = prof.ch_strict;
			c->sweep_steps++;

			act->set_lo = 1;
			act->lo_hz = prof.lo_hz;
			act->ch_min = prof.ch_min;
			act->ch_max = prof.ch_max;
			act->ch_strict = prof.ch_strict;
		}
		return;
	}

	/* ---- Mode 2: non-wide or manual narrow filter or adaptive disabled ---- */
	if (c->mode != ESB_BAND_WIDE || c->base_filter_mhz != 320 || !c->adaptive_enabled) {
		if (c->clip_narrowed || c->follow_narrowed) {
			c->clip_narrowed = 0;
			c->follow_narrowed = 0;
			c->clip_quiet_ms = 0;
			c->filter_reason = ESB_FILTER_STATIC;
			if (c->active_filter_mhz != c->base_filter_mhz) {
				c->active_filter_mhz = c->base_filter_mhz;
				act->set_filter = 1;
				act->filter_mhz = c->base_filter_mhz;
			}
		}
		return;
	}

	/* ---- Mode 3: ESB_BAND_WIDE with base_filter_mhz == 320 & adaptive enabled ---- */

	/* 3a. --follow in-band narrowing: narrow 320->160 MHz ONLY when locked onto channels
	 * whose maximum offset from LO is <= 40 MHz (<-0.7 dB ripple), reverting to 320 MHz
	 * immediately during full-band discovery windows or if any tracked channel > 40 MHz. */
	double max_off = s->follow_tracking ? esb_mask_max_offset_hz(s->follow_lo, s->follow_hi, c->active_lo_hz) : -1.0;
	int want_follow_narrow = (s->follow_tracking && max_off >= 0.0 && max_off <= ESB_FOLLOW_NARROW_MAX_OFF_HZ);

	if (want_follow_narrow && !c->follow_narrowed)
		c->follow_steps++;
	c->follow_narrowed = want_follow_narrow;

	/* 3b. Clip-triggered adaptive 320->160 MHz (evaluated on 1-second clip windows). */
	if (s->clip_window_ms > 0) {
		int cdt = s->clip_window_ms;

		if (!c->clip_narrowed) {
			if (c->reverted_recently_ms > 0) {
				c->reverted_recently_ms -= cdt;
				if (c->reverted_recently_ms < 0)
					c->reverted_recently_ms = 0;
			}
			/* Trigger only on proven out-of-band sustained ADC clipping:
			 * peak >= CLIP, oob_clips >= CLIP_LOOKS_STEP, and >= 50% of clips are OOB. */
			if (s->peak >= ESB_ADAPT_CLIP_LEVEL &&
			    s->oob_clips >= ESB_ADAPT_CLIP_LOOKS_STEP &&
			    s->oob_clips * 2 >= s->clips) {
				int was_wide = (c->active_filter_mhz == 320);

				c->clip_narrowed = 1;
				c->clip_quiet_ms = 0;
				c->wide_clean_ms = 0;
				c->clip_steps++;
				if (c->reverted_recently_ms > 0) {
					c->recover_hold_ms *= 2;
					if (c->recover_hold_ms > ESB_ADAPT_RECOVER_MAX_MS)
						c->recover_hold_ms = ESB_ADAPT_RECOVER_MAX_MS;
					c->reverted_recently_ms = 0;
				}
				/* Step RF_FILTER 320->160 BEFORE dropping LNA so LNA stays at (4,9)
				 * if the analog filter clears the out-of-band blocker. */
				if (was_wide)
					act->hold_gain = 1;
			} else if (s->clips < ESB_ADAPT_CLIP_LOOKS_UP && s->hots < ESB_ADAPT_HOT_LOOKS_UP) {
				c->wide_clean_ms += cdt;
				if (c->wide_clean_ms >= ESB_ADAPT_CLEAN_RESET_MS) {
					c->recover_hold_ms = ESB_ADAPT_RECOVER_MIN_MS;
					c->wide_clean_ms = ESB_ADAPT_CLEAN_RESET_MS;
				}
			} else {
				c->wide_clean_ms = 0;
			}
		} else {
			/* Hysteresis recovery: require sustained quiet at rung 0 (max gain)
			 * before widening 160->320 MHz back out. */
			if (s->clips < ESB_ADAPT_CLIP_LOOKS_UP &&
			    s->hots < ESB_ADAPT_HOT_LOOKS_UP &&
			    s->rung == 0) {
				c->clip_quiet_ms += cdt;
				if (c->clip_quiet_ms >= c->recover_hold_ms) {
					c->clip_narrowed = 0;
					c->clip_quiet_ms = 0;
					c->wide_clean_ms = 0;
					c->reverted_recently_ms = ESB_ADAPT_FLAP_WINDOW_MS;
				}
			} else {
				c->clip_quiet_ms = 0;
			}
		}
	}

	/* 3c. Compute effective filter & reason; emit RF_FILTER change if needed. */
	int want_filter = (c->clip_narrowed || c->follow_narrowed) ? 160 : 320;
	enum esb_filter_reason want_reason = c->clip_narrowed ? ESB_FILTER_CLIP
					   : (c->follow_narrowed ? ESB_FILTER_FOLLOW : ESB_FILTER_STATIC);

	c->filter_reason = want_reason;
	if (want_filter != c->active_filter_mhz) {
		c->active_filter_mhz = want_filter;
		act->set_filter = 1;
		act->filter_mhz = want_filter;
	}
}

/* ---- 10 Hz LPF-first per-chain auto-gain controller ------------------------------------------- */

/* LPF-first ladder: sheds 4..8 dB via baseband LPF (9->7->5) BEFORE stepping down the LNA
 * so receiver noise figure stays pinned near ~2.5 dB under moderate blockers. Measured MT7976
 * attenuation steps are strictly monotonic across all rungs. */
static const struct esb_gain_rung esb_gain_ladder[ESB_GAIN_RUNGS] = {
	{ 4, 9, 0.0f },
	{ 4, 7, 4.0f },
	{ 4, 5, 8.0f },
	{ 3, 7, 9.6f },
	{ 3, 5, 13.6f },
	{ 2, 7, 15.4f },
	{ 2, 5, 19.4f },
	{ 1, 5, 25.5f },
	{ 0, 5, 32.3f },
	{ 0, 0, ESB_GAIN_UNKNOWN },
};

struct esb_gain_rung esb_gain_ladder_rung(int rung)
{
	if (rung < 0)
		rung = 0;
	else if (rung >= ESB_GAIN_RUNGS)
		rung = ESB_GAIN_RUNGS - 1;
	return esb_gain_ladder[rung];
}

float esb_gain_fixed_less_db(int lna, int lpf)
{
	static const float lna_less_db[5] = { 24.3f, 17.5f, 11.4f, 5.6f, 0.0f };

	if (lna < 0 || lna > 4 || lpf <= 0 || lpf > 9)
		return ESB_GAIN_UNKNOWN;
	return lna_less_db[lna] + 2.0f * (float)(9 - lpf);
}

float esb_gain_effective_less_db(int n_chains, const float less_db[ESB_GAIN_CHAINS])
{
	if (!less_db)
		return ESB_GAIN_UNKNOWN;
	if (n_chains <= 1)
		return less_db[0];
	float d0 = less_db[0], d1 = less_db[1];

	if (d0 == ESB_GAIN_UNKNOWN && d1 == ESB_GAIN_UNKNOWN)
		return ESB_GAIN_UNKNOWN;
	if (d0 == ESB_GAIN_UNKNOWN)
		return d1 + 3.0103f;
	if (d1 == ESB_GAIN_UNKNOWN)
		return d0 + 3.0103f;
	if (fabsf(d0 - d1) < 1e-4f)
		return d0;
	double lin = 0.5 * (pow(10.0, -(double)d0 / 10.0) + pow(10.0, -(double)d1 / 10.0));

	return (float)(-10.0 * log10(lin));
}

void esb_gain_ctrl_init(struct esb_gain_ctrl *g, int n_chains)
{
	if (!g)
		return;
	memset(g, 0, sizeof(*g));
	g->n_chains = (n_chains >= 2) ? ESB_GAIN_CHAINS : 1;
	for (int c = 0; c < ESB_GAIN_CHAINS; c++)
		g->ch[c].release_hold_ms = ESB_GAIN_RELEASE_MIN_MS;
}

void esb_gain_ctrl_reset(struct esb_gain_ctrl *g)
{
	if (!g)
		return;
	int nc = g->n_chains;
	uint64_t prev_steps = g->steps;

	esb_gain_ctrl_init(g, nc);
	g->steps = prev_steps;
}

void esb_gain_ctrl_set_chains(struct esb_gain_ctrl *g, int n_chains)
{
	if (!g)
		return;
	int nc = (n_chains >= 2) ? ESB_GAIN_CHAINS : 1;

	if (nc == 1 && g->n_chains > 1) {
		int mr = esb_gain_ctrl_max_rung(g);

		g->ch[0].rung = mr;
		g->ch[0].quiet_ms = 0;
		g->ch[1] = g->ch[0];
	}
	g->n_chains = nc;
}

void esb_gain_ctrl_hold(struct esb_gain_ctrl *g, int ms)
{
	if (!g || ms <= 0)
		return;
	if (ms > g->hold_ms)
		g->hold_ms = ms;
}

int esb_gain_ctrl_max_rung(const struct esb_gain_ctrl *g)
{
	if (!g)
		return 0;
	int mr = g->ch[0].rung;

	if (g->n_chains > 1 && g->ch[1].rung > mr)
		mr = g->ch[1].rung;
	return mr;
}

static int scale_thresh(int per_100ms, int dt_ms, int min_v)
{
	int v = (per_100ms * dt_ms + 50) / 100;

	return v < min_v ? min_v : v;
}

void esb_gain_ctrl_step(struct esb_gain_ctrl *g, const struct esb_gain_sample *s,
			struct esb_gain_action *act)
{
	if (act)
		memset(act, 0, sizeof(*act));
	if (!g || !s || !act)
		return;

	int dt_ms = s->dt_ms > 0 ? s->dt_ms : ESB_GAIN_TICK_MS;
	int held = s->hold ? 1 : 0;

	if (g->hold_ms > 0) {
		held = 1;
		g->hold_ms -= dt_ms;
		if (g->hold_ms < 0)
			g->hold_ms = 0;
	}

	int clip_step = scale_thresh(ESB_GAIN_CLIP_100MS, dt_ms, 1);
	int clip_fast = scale_thresh(ESB_GAIN_CLIP_FAST_100MS, dt_ms, 2);
	int clip_up = scale_thresh(ESB_GAIN_CLIP_UP_100MS, dt_ms, 1);
	int hot_up = scale_thresh(ESB_GAIN_HOT_UP_100MS, dt_ms, 1);
	int nc = g->n_chains >= 2 ? ESB_GAIN_CHAINS : 1;

	for (int c = 0; c < nc; c++) {
		struct esb_gain_chain_state *st = &g->ch[c];
		int pk = s->peak[c];
		int cl = s->clips[c];
		int ht = s->hots[c];

		if (nc == 1) {
			if (s->peak[1] > pk)
				pk = s->peak[1];
			if (s->clips[1] > cl)
				cl = s->clips[1];
			if (s->hots[1] > ht)
				ht = s->hots[1];
		}

		if (st->raised_recently_ms > 0) {
			st->raised_recently_ms -= dt_ms;
			if (st->raised_recently_ms < 0)
				st->raised_recently_ms = 0;
		}
		if (st->release_hold_ms < ESB_GAIN_RELEASE_MIN_MS)
			st->release_hold_ms = ESB_GAIN_RELEASE_MIN_MS;

		int prev_rung = st->rung;
		int to = prev_rung;

		if (!held && pk >= ESB_GAIN_CLIP_LEVEL && cl >= clip_step && prev_rung + 1 < ESB_GAIN_RUNGS) {
			int step = (cl >= clip_fast && prev_rung + 2 < ESB_GAIN_RUNGS) ? 2 : 1;

			to = prev_rung + step;
			st->quiet_ms = 0;
			st->clean_ms = 0;
			if (st->raised_recently_ms > 0) {
				st->release_hold_ms *= 2;
				if (st->release_hold_ms > ESB_GAIN_RELEASE_MAX_MS)
					st->release_hold_ms = ESB_GAIN_RELEASE_MAX_MS;
				st->raised_recently_ms = 0;
			}
		} else if (cl < clip_up && ht < hot_up) {
			st->clean_ms += dt_ms;
			if (st->clean_ms >= ESB_GAIN_CLEAN_RESET_MS) {
				st->clean_ms = ESB_GAIN_CLEAN_RESET_MS;
				st->release_hold_ms = ESB_GAIN_RELEASE_MIN_MS;
			}
			if (prev_rung > 0) {
				st->quiet_ms += dt_ms;
				if (st->quiet_ms >= st->release_hold_ms) {
					to = prev_rung - 1;
					st->quiet_ms = 0;
					st->raised_recently_ms = ESB_GAIN_FLAP_WIN_MS;
				}
			}
		} else {
			st->quiet_ms = 0;
			st->clean_ms = 0;
		}

		if (to != prev_rung) {
			st->rung = to;
			act->changed[c] = 1;
			act->any_changed = 1;
			g->steps++;
		}
	}

	if (nc == 1) {
		g->ch[1] = g->ch[0];
		act->changed[1] = act->changed[0];
	}
	for (int c = 0; c < ESB_GAIN_CHAINS; c++) {
		struct esb_gain_rung r = esb_gain_ladder_rung(g->ch[c].rung);

		act->rung[c] = g->ch[c].rung;
		act->lna[c] = r.lna;
		act->lpf[c] = r.lpf;
		act->less_db[c] = r.less_db;
	}
	act->eff_less_db = esb_gain_effective_less_db(nc, act->less_db);
}
