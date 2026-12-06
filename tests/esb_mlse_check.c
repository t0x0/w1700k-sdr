// SPDX-License-Identifier: MIT
/* Unit tests for T1-02:
 *   1. 10 Hz LPF-first auto-gain ladder, fast clip backoff, smooth anti-flap release & OOB hold
 *   2. Independent per-chain gain control + dual-RX per-chain clip metrics + global fallback
 *   3. Preamble & known-address coherent CFO refinement (eliminating DC-imbalance CFO bias)
 *   4. 4-State GFSK Viterbi MLSE (PSP + SOVA) weak-signal recovery vs hard slicing (2M/1M/250k)
 *   5. Zero false positives on pure noise & unknown addresses + zero regression on clean bursts
 */
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esb.h"

/* Deterministic xorshift64* + Box-Muller AWGN for reproducible testing. */
static uint64_t rng_state = 0x5eed12349abcdef1ull;

static double rng_u01(void)
{
	uint64_t x = rng_state;

	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	rng_state = x;
	return (double)((x * 2685821657736338717ull) >> 11) * (1.0 / 9007199254740992.0);
}

static void rng_gauss2(double *g0, double *g1)
{
	double u1 = rng_u01();
	double u2 = rng_u01();

	if (u1 < 1e-12)
		u1 = 1e-12;
	double r = sqrt(-2.0 * log(u1));
	double th = 2.0 * M_PI * u2;

	*g0 = r * cos(th);
	*g1 = r * sin(th);
}

static int push_byte_msb(uint8_t *bits, int at, uint8_t b)
{
	for (int i = 7; i >= 0; i--)
		bits[at++] = (uint8_t)((b >> i) & 1u);
	return at;
}

static int build_esb_frame(uint8_t *bits, const uint8_t *addr, int addr_len,
			   const uint8_t *pay, int pay_len, int pid, int no_ack)
{
	int k = 0;
	uint8_t pre = (addr[0] & 0x80u) ? 0xAAu : 0x55u;

	k = push_byte_msb(bits, k, pre);
	int body_start = k;

	for (int i = 0; i < addr_len; i++)
		k = push_byte_msb(bits, k, addr[i]);
	for (int i = 5; i >= 0; i--)
		bits[k++] = (uint8_t)((pay_len >> i) & 1);
	bits[k++] = (uint8_t)((pid >> 1) & 1);
	bits[k++] = (uint8_t)(pid & 1);
	bits[k++] = (uint8_t)(no_ack & 1);
	for (int i = 0; i < pay_len; i++)
		k = push_byte_msb(bits, k, pay[i]);
	uint16_t crc = esb_crc16(bits + body_start, k - body_start);

	k = push_byte_msb(bits, k, (uint8_t)(crc >> 8));
	k = push_byte_msb(bits, k, (uint8_t)(crc & 0xffu));
	return k;
}

static void make_gfsk_pulse(int sps, double *g)
{
	const double k_erf = 2.66822313;
	const double half_n = 0.5 * (double)(3 * sps - 1);

	for (int i = 0; i < 3 * sps; i++) {
		double t = ((double)i - half_n) / (double)sps;

		g[i] = 0.5 * (erf(k_erf * (t + 0.5)) - erf(k_erf * (t - 0.5)));
	}
	double sum = 0.0;

	for (int j = 0; j < sps; j++)
		sum += g[j] + g[j + sps] + g[j + 2 * sps];
	double norm = (double)sps / sum;

	for (int i = 0; i < 3 * sps; i++)
		g[i] *= norm;
}

/* Modulate bits[0..nb-1] with BT=0.5 GFSK at `sps` samples/symbol, modulation index `h`,
 * carrier offset `cfo_rad` (rad/sample), surrounded by `pad_pre`/`pad_post` quiet samples. */
static int modulate_gfsk(const uint8_t *bits, int nb, int sps, double h, double cfo_rad,
			 int pad_pre, int pad_post, double amp, double sigma, cf *out, int max_out)
{
	int sig_n = nb * sps;
	int total = pad_pre + sig_n + pad_post;

	assert(total <= max_out);
	double g[3 * 32];

	make_gfsk_pulse(sps, g);
	const double dev = M_PI * h / (double)sps;
	double ph = 0.7;	/* arbitrary non-zero initial carrier phase */

	for (int i = 0; i < pad_pre; i++) {
		double nr = 0.0, ni = 0.0;

		if (sigma > 0.0)
			rng_gauss2(&nr, &ni);
		out[i] = (float)(sigma * nr) + (float)(sigma * ni) * I;
	}
	for (int k = 0; k < nb; k++) {
		double bp = (k > 0) ? (bits[k - 1] ? 1.0 : -1.0) : 0.0;
		double bc = bits[k] ? 1.0 : -1.0;
		double bn = (k + 1 < nb) ? (bits[k + 1] ? 1.0 : -1.0) : 0.0;

		for (int j = 0; j < sps; j++) {
			int idx = pad_pre + k * sps + j;
			double nr = 0.0, ni = 0.0;

			if (sigma > 0.0)
				rng_gauss2(&nr, &ni);
			double xr = amp * cos(ph) + sigma * nr;
			double xi = amp * sin(ph) + sigma * ni;

			out[idx] = (float)xr + (float)xi * I;
			ph += cfo_rad + dev * (bp * g[2 * sps + j] + bc * g[sps + j] + bn * g[j]);
		}
	}
	for (int i = 0; i < pad_post; i++) {
		double nr = 0.0, ni = 0.0;

		if (sigma > 0.0)
			rng_gauss2(&nr, &ni);
		out[pad_pre + sig_n + i] = (float)(sigma * nr) + (float)(sigma * ni) * I;
	}
	return total;
}

struct hit_buf {
	int count;
	struct esb_packet last;
};

static void on_hit(void *ctx, const struct esb_packet *p)
{
	struct hit_buf *hb = ctx;

	hb->count++;
	hb->last = *p;
}

static uint32_t pack14(int i_v, int q_v)
{
	uint32_t iu = (uint32_t)(i_v & 0x3fff);
	uint32_t qu = (uint32_t)(q_v & 0x3fff);

	return (iu << 16) | qu;
}

static void noop_burst(void *ctx, const struct esb_burst *b)
{
	(void)ctx;
	(void)b;
}

static void test_lpf_first_auto_gain_and_per_chain(void)
{
	/* 1a. Verify 10-rung LPF-first ladder monotonicity & exact (LNA, LPF) progression. */
	static const int want[ESB_GAIN_RUNGS][2] = {
		{ 4, 9 }, { 4, 7 }, { 4, 5 }, { 3, 7 }, { 3, 5 },
		{ 2, 7 }, { 2, 5 }, { 1, 5 }, { 0, 5 }, { 0, 0 },
	};
	float prev_db = -1.0f;

	for (int r = 0; r < ESB_GAIN_RUNGS; r++) {
		struct esb_gain_rung gr = esb_gain_ladder_rung(r);

		assert(gr.lna == want[r][0] && gr.lpf == want[r][1]);
		if (r + 1 < ESB_GAIN_RUNGS) {
			assert(gr.less_db > prev_db);
			prev_db = gr.less_db;
		} else {
			assert(gr.less_db == ESB_GAIN_UNKNOWN);
		}
	}

	/* 1b. 10 Hz LPF-first clip backoff: steps LPF 9->7->5 BEFORE touching LNA! */
	struct esb_gain_ctrl g;
	struct esb_gain_action act;

	esb_gain_ctrl_init(&g, 1);
	struct esb_gain_sample clip = {
		.dt_ms = 100, .peak = { 8000, 0 }, .clips = { 120, 0 }, .hots = { 200, 0 }, .hold = 0
	};

	esb_gain_ctrl_step(&g, &clip, &act);
	assert(act.any_changed && act.rung[0] == 1 && act.lna[0] == 4 && act.lpf[0] == 7);
	esb_gain_ctrl_step(&g, &clip, &act);
	assert(act.any_changed && act.rung[0] == 2 && act.lna[0] == 4 && act.lpf[0] == 5);
	esb_gain_ctrl_step(&g, &clip, &act);
	assert(act.any_changed && act.rung[0] == 3 && act.lna[0] == 3 && act.lpf[0] == 7);

	/* Fast severe clipping (clips >= 400 in 100 ms) drops 2 rungs in one 100 ms tick. */
	struct esb_gain_sample severe = {
		.dt_ms = 100, .peak = { 8191, 0 }, .clips = { 500, 0 }, .hots = { 600, 0 }, .hold = 0
	};
	esb_gain_ctrl_step(&g, &severe, &act);
	assert(act.any_changed && act.rung[0] == 5 && act.lna[0] == 2 && act.lpf[0] == 7);

	/* OOB filter hold suppresses down-step for 1000 ms. */
	esb_gain_ctrl_hold(&g, 1000);
	for (int t = 0; t < 10; t++) {
		esb_gain_ctrl_step(&g, &clip, &act);
		assert(!act.any_changed && act.rung[0] == 5);
	}
	esb_gain_ctrl_step(&g, &clip, &act);
	assert(act.any_changed && act.rung[0] == 6);

	/* Smooth release after 2000 ms quiet (20 x 100 ms ticks) + anti-flap backoff doubling. */
	struct esb_gain_sample quiet = {
		.dt_ms = 100, .peak = { 1200, 0 }, .clips = { 0, 0 }, .hots = { 0, 0 }, .hold = 0
	};
	for (int t = 0; t < 19; t++) {
		esb_gain_ctrl_step(&g, &quiet, &act);
		assert(!act.any_changed && act.rung[0] == 6);
	}
	esb_gain_ctrl_step(&g, &quiet, &act);
	assert(act.any_changed && act.rung[0] == 5);

	/* Immediate re-clip within 3000 ms flap window doubles release hold 2000 -> 4000 ms. */
	esb_gain_ctrl_step(&g, &clip, &act);
	assert(act.any_changed && act.rung[0] == 6);
	assert(g.ch[0].release_hold_ms == 4000);
	for (int t = 0; t < 39; t++) {
		esb_gain_ctrl_step(&g, &quiet, &act);
		assert(!act.any_changed && act.rung[0] == 6);
	}
	esb_gain_ctrl_step(&g, &quiet, &act);
	assert(act.any_changed && act.rung[0] == 5);

	/* 1c. Per-chain independent gain: Chain 0 clips while Chain 1 stays at (4,9). */
	esb_gain_ctrl_init(&g, 2);
	struct esb_gain_sample asym = {
		.dt_ms = 100, .peak = { 8100, 1200 }, .clips = { 150, 0 }, .hots = { 200, 0 }, .hold = 0
	};
	esb_gain_ctrl_step(&g, &asym, &act);
	assert(act.changed[0] == 1 && act.changed[1] == 0);
	assert(act.lna[0] == 4 && act.lpf[0] == 7);
	assert(act.lna[1] == 4 && act.lpf[1] == 9);
	esb_gain_ctrl_step(&g, &asym, &act);
	assert(act.changed[0] == 1 && act.changed[1] == 0);
	assert(act.lna[0] == 4 && act.lpf[0] == 5);
	assert(act.lna[1] == 4 && act.lpf[1] == 9);
	/* Effective attenuation of (8.0 dB, 0.0 dB) dual-RX average is -10*log10(0.5*(10^-0.8 + 1)) = 2.37 dB. */
	assert(fabsf(act.eff_less_db - 2.3713f) < 0.05f);

	/* Fallback to global mode unifies to max(rung[0], rung[1]). */
	esb_gain_ctrl_set_chains(&g, 1);
	assert(g.n_chains == 1 && g.ch[0].rung == 2 && g.ch[1].rung == 2);

	/* 1d. Per-chain peak/clips/hots isolation inside esb_detect dual-RX loop. */
	struct esb_detect_cfg dcfg = {
		.fs = 160e6, .lo_hz = 2462.5e6, .open_db = 10.0f, .strong_db = 14.0f,
		.max_us = 1600.0, .dual_rx = 1,
	};
	struct esb_detect *det = esb_detect_new(&dcfg, noop_burst, NULL);

	assert(det != NULL);
	uint32_t *slice = calloc(ESB_SLICE_SAMPLES, sizeof(uint32_t));

	assert(slice != NULL);
	/* Dual-RX beat layout: 4 words per 2 time samples: [p0_t0, p0_t1, p1_t0, p1_t1].
	 * Clip path 0 at +8050 while path 1 stays quiet at +500. */
	for (int i = 0; i < ESB_SLICE_SAMPLES; i += 4) {
		slice[i + 0] = pack14(8050, 0);
		slice[i + 1] = pack14(8050, 0);
		slice[i + 2] = pack14(500, 0);
		slice[i + 3] = pack14(500, 0);
	}
	esb_detect_slice(det, 0, slice);
	int pk0 = 0, cl0 = 0, ht0 = 0, pk1 = 0, cl1 = 0, ht1 = 0;

	esb_detect_take_chain_metrics(det, 0, &pk0, &cl0, &ht0);
	esb_detect_take_chain_metrics(det, 1, &pk1, &cl1, &ht1);
	assert(pk0 == 8050 && cl0 > 0 && ht0 > 0);
	assert(pk1 == 500 && cl1 == 0 && ht1 == 0);
	free(slice);
	esb_detect_free(det);
	printf("PASS test_lpf_first_auto_gain_and_per_chain\n");
}

static void test_cfo_refinement_dc_unbalanced(void)
{
	const uint8_t addr[5] = { 0xD3, 0x59, 0xB4, 0x3A, 0xC5 };
	uint8_t zero_pay[32];
	uint8_t fbits[512];

	memset(zero_pay, 0, sizeof(zero_pay));
	int nb = build_esb_frame(fbits, addr, 5, zero_pay, 32, 1, 0);
	const int sps = 4;
	const double true_cfo = 2.0 * M_PI * 120e3 / ESB_CHAN_FS_HZ;
	const double biased_init = 2.0 * M_PI * 40e3 / ESB_CHAN_FS_HZ;	/* 80 kHz CFO bias! */
	const double sigma = sqrt((double)sps / (2.0 * pow(10.0, 10.0 / 10.0)));	/* Eb/N0 = 10 dB */

	cf *iq = malloc(4096 * sizeof(cf));

	assert(iq != NULL);
	struct esb_known_addr ka = { .addr_len = 5, .kind = ESB_ENHANCED, .payload_len = 32 };

	memcpy(ka.addr, addr, 5);

	double max_err_known = 0.0, sum_err_pre = 0.0;
	const int trials = 20;

	for (int t = 0; t < trials; t++) {
		int pad_pre = 24 + (t % 7);
		int n = modulate_gfsk(fbits, nb, sps, 0.32, true_cfo, pad_pre, 24, 1.0, sigma, iq, 4096);
		struct esb_cfo_ref rk, rp;

		assert(esb_demod_refine_cfo(iq, n, pad_pre, n - 24, sps, biased_init, &ka, 1, &rk) == 1);
		assert(rk.anchor_is_known == 1);
		double err_k = fabs(rk.cfo_rad - true_cfo) * (ESB_CHAN_FS_HZ / (2.0 * M_PI));

		if (err_k > max_err_known)
			max_err_known = err_k;
		assert(abs(rk.anchor_sample - (pad_pre + 8 * sps)) <= 1);

		/* Preamble-only mode (known == NULL) also corrects 80 kHz bias substantially. */
		int ok_p = esb_demod_refine_cfo(iq, n, pad_pre, n - 24, sps, biased_init, NULL, 0, &rp);
		assert(ok_p == 1 && rp.anchor_is_known == 0);
		double err_p = fabs(rp.cfo_rad - true_cfo) * (ESB_CHAN_FS_HZ / (2.0 * M_PI));

		sum_err_pre += err_p;
	}
	assert(max_err_known < 10000.0);
	assert(sum_err_pre / (double)trials < 35000.0);

	/* Modulation index adaptation for clone transmitter (h = 0.45). */
	{
		int n = modulate_gfsk(fbits, nb, sps, 0.45, true_cfo, 24, 24, 1.0, sigma * 0.6, iq, 4096);
		struct esb_cfo_ref r_clone;

		assert(esb_demod_refine_cfo(iq, n, 24, n - 24, sps, biased_init, &ka, 1, &r_clone) == 1);
		assert(r_clone.h_mod >= 0.38f);
	}

	/* XN297 on-air address scramble table alignment (xn297_scramble[0..addr_len-1] after 0x71 0x0F 0x55). */
	{
		const uint8_t xn_addr[5] = { 0xA1, 0xB2, 0xC3, 0xD4, 0xE5 };
		uint8_t xbits[512];
		int xk = 0;

		xk = push_byte_msb(xbits, xk, 0x71u);
		xk = push_byte_msb(xbits, xk, 0x0Fu);
		xk = push_byte_msb(xbits, xk, 0x55u);
		for (int i = 0; i < 5; i++)
			xk = push_byte_msb(xbits, xk, (uint8_t)(xn_addr[i] ^ xn297_scramble[i]));
		for (int i = 0; i < 16; i++)
			xk = push_byte_msb(xbits, xk, (uint8_t)(0x33u ^ xn297_scramble[5 + i]));
		int n = modulate_gfsk(xbits, xk, sps, 0.32, true_cfo, 20, 20, 1.0, sigma * 0.7, iq, 4096);
		struct esb_known_addr kxn = { .addr_len = 5, .kind = ESB_XN297, .payload_len = 16 };

		memcpy(kxn.addr, xn_addr, 5);
		struct esb_cfo_ref rxn;

		assert(esb_demod_refine_cfo(iq, n, 20, n - 20, sps, biased_init, &kxn, 1, &rxn) == 1);
		assert(rxn.anchor_is_known == 1);
		assert(abs(rxn.anchor_sample - (20 + 24 * sps)) <= 1);
		double err_xn = fabs(rxn.cfo_rad - true_cfo) * (ESB_CHAN_FS_HZ / (2.0 * M_PI));

		assert(err_xn < 10000.0);
	}

	free(iq);
	printf("PASS test_cfo_refinement_dc_unbalanced (max_known_err=%.0f Hz, mean_pre_err=%.0f Hz)\n",
	       max_err_known, sum_err_pre / (double)trials);
}

static void run_mlse_rate_test(const char *label, int sps, double h_tx, double ebn0_db,
			       int trials, int min_mlse_pct, int max_hard_pct)
{
	rng_state = 0x5eed12349abcdef1ull ^ ((uint64_t)sps * 0x9e3779b97f4a7c15ull);
	const uint8_t addr[5] = { 0xE7, 0xD3, 0xF0, 0x35, 0x77 };
	uint8_t pay[32];
	uint8_t fbits[512];

	for (int i = 0; i < 32; i++)
		pay[i] = (uint8_t)((i * 37 + 0x15) & 0xff);
	int nb = build_esb_frame(fbits, addr, 5, pay, 32, 2, 1);
	struct esb_known_addr ka = { .addr_len = 5, .kind = ESB_ENHANCED, .payload_len = 32 };

	memcpy(ka.addr, addr, 5);
	struct esb_scan_cfg scfg;

	esb_scan_cfg_default(&scfg);

	int max_n = nb * sps + 12 * sps + 64;
	cf *iq = malloc((size_t)max_n * sizeof(cf));
	cf *iq_filt = malloc((size_t)max_n * sizeof(cf));
	float *freq = malloc((size_t)max_n * sizeof(float));
	float *pwr = malloc((size_t)max_n * sizeof(float));
	uint8_t *bits = malloc(2048);
	float *llr = malloc(2048 * sizeof(float));

	assert(iq && iq_filt && freq && pwr && bits && llr);

	double sigma = sqrt((double)sps / (2.0 * pow(10.0, ebn0_db / 10.0)));
	double true_cfo = 2.0 * M_PI * (sps == 32 ? 22e3 : 45e3) / ESB_CHAN_FS_HZ;
	int hard_ok = 0, mlse_ok = 0;

	for (int t = 0; t < trials; t++) {
		int pad_pre = 4 * sps + (t % sps);
		int pad_post = 4 * sps;
		int n = modulate_gfsk(fbits, nb, sps, h_tx, true_cfo, pad_pre, pad_post, 1.0, sigma, iq, max_n);

		/* Pass 1: standard hard slicing (+ pre-LPF for 1M/250k). */
		double mw = 0.0, init_mlse_w = 0.0;
		float mp = 0.0f, pthr = 0.0f;
		int af = 0, al = 0, raw_af = 0, raw_al = 0;
		int nf = esb_demod_prep(iq, n, freq, pwr, &mw, &mp, &pthr, &raw_af, &raw_al);

		af = raw_af;
		al = raw_al;
		init_mlse_w = mw;
		if (sps > 4) {
			double mw_f = 0.0;

			assert(esb_demod_prefilter(iq, n, mw, sps, iq_filt) == n);
			nf = esb_demod_prep(iq_filt, n, freq, pwr, &mw_f, &mp, &pthr, &af, &al);
			init_mlse_w = mw + mw_f;
			mw = mw_f;
		}
		int hb_n = esb_demod_slice_soft(freq, pwr, nf, af, al, sps, mw, pthr, bits, llr, 2048, NULL);
		struct hit_buf hh = { 0 };

		esb_scan(bits, hb_n, &scfg, on_hit, &hh);
		if (hh.count > 0 && memcmp(hh.last.payload, pay, 32) == 0)
			hard_ok++;

		/* Pass 2: Preamble/address CFO refinement + 4-State GFSK Viterbi MLSE + Chase-2 on raw IQ. */
		struct esb_cfo_ref cref;

		esb_demod_refine_cfo(iq, n, raw_af, raw_al, sps, init_mlse_w, &ka, 1, &cref);
		int mb_n = esb_demod_mlse4(iq, n, raw_af, raw_al, sps, cref.cfo_rad, cref.h_mod,
					   cref.anchor_sample, bits, llr, 2048, NULL);
		struct hit_buf mh = { 0 };

		esb_scan_known_chase(bits, llr, mb_n, &scfg, &ka, 1, NULL, 0, 2, on_hit, &mh);
		if (mh.count > 0 && memcmp(mh.last.payload, pay, 32) == 0)
			mlse_ok++;
	}

	int hard_pct = (100 * hard_ok) / trials;
	int mlse_pct = (100 * mlse_ok) / trials;

	printf("  %s @ Eb/N0=%.1f dB: hard=%d/%d (%d%%)  MLSE4+SOVA=%d/%d (%d%%)\n",
	       label, ebn0_db, hard_ok, trials, hard_pct, mlse_ok, trials, mlse_pct);
	assert(hard_pct <= max_hard_pct);
	assert(mlse_pct >= min_mlse_pct);

	/* Clean-burst zero-regression check. */
	{
		int pad_pre = 4 * sps + 1;
		int n = modulate_gfsk(fbits, nb, sps, h_tx, true_cfo, pad_pre, 4 * sps, 1.0, 0.0, iq, max_n);
		struct esb_cfo_ref cref;

		esb_demod_refine_cfo(iq, n, pad_pre, n - 4 * sps, sps, true_cfo, &ka, 1, &cref);
		int mb_n = esb_demod_mlse4(iq, n, pad_pre, n - 4 * sps, sps, cref.cfo_rad, cref.h_mod,
					   cref.anchor_sample, bits, llr, 2048, NULL);
		struct hit_buf mh = { 0 };

		esb_scan(bits, mb_n, &scfg, on_hit, &mh);
		assert(mh.count == 1 && memcmp(mh.last.addr, addr, 5) == 0 &&
		       memcmp(mh.last.payload, pay, 32) == 0);
	}

	free(iq);
	free(iq_filt);
	free(freq);
	free(pwr);
	free(bits);
	free(llr);
}

static void test_mlse4_weak_signal_and_zero_false_positives(void)
{
	printf("Running MLSE4 weak-signal benchmark:\n");
	run_mlse_rate_test("2 Mbps (h=0.32)",   4, 0.32, 10.5, 40, 80, 15);
	run_mlse_rate_test("1 Mbps (h=0.32)",   8, 0.32, 11.0, 30, 80, 15);
	run_mlse_rate_test("250 kbps (h=1.28)", 32, 1.28, 9.0, 20, 80, 15);

	/* Pure AWGN noise + unknown-address bursts -> strictly 0 false positives / 0 false devices! */
	const uint8_t known_addr[5] = { 0xE7, 0xD3, 0xF0, 0x35, 0x77 };
	const uint8_t other_addr[5] = { 0x11, 0x22, 0x33, 0x44, 0x55 };
	struct esb_known_addr ka = { .addr_len = 5, .kind = ESB_ENHANCED, .payload_len = 32 };

	memcpy(ka.addr, known_addr, 5);
	struct esb_scan_cfg scfg;

	esb_scan_cfg_default(&scfg);

	cf *iq = malloc(2048 * sizeof(cf));
	uint8_t *bits = malloc(1024);
	float *llr = malloc(1024 * sizeof(float));

	assert(iq && bits && llr);

	for (int t = 0; t < 50; t++) {
		for (int i = 0; i < 1600; i++) {
			double nr, ni;

			rng_gauss2(&nr, &ni);
			iq[i] = (float)nr + (float)ni * I;
		}
		struct esb_cfo_ref cref;

		esb_demod_refine_cfo(iq, 1600, 16, 1584, 4, 0.0, &ka, 1, &cref);
		int mb_n = esb_demod_mlse4(iq, 1600, 16, 1584, 4, cref.cfo_rad, cref.h_mod,
					   cref.anchor_sample, bits, llr, 1024, NULL);
		struct hit_buf mh = { 0 };

		esb_scan_known_chase(bits, llr, mb_n, &scfg, &ka, 1, NULL, 0, 2, on_hit, &mh);
		assert(mh.count == 0);
	}

	/* Clean packet from an UNKNOWN address must NOT be emitted by known-only MLSE retry. */
	uint8_t fbits[512], pay[16];

	for (int i = 0; i < 16; i++)
		pay[i] = (uint8_t)(0xA0 + i);
	int nb = build_esb_frame(fbits, other_addr, 5, pay, 16, 0, 0);
	int n = modulate_gfsk(fbits, nb, 4, 0.32, 0.02, 16, 16, 1.0, 0.0, iq, 2048);
	struct esb_cfo_ref cref;

	esb_demod_refine_cfo(iq, n, 16, n - 16, 4, 0.02, &ka, 1, &cref);
	int mb_n = esb_demod_mlse4(iq, n, 16, n - 16, 4, cref.cfo_rad, cref.h_mod,
				   cref.anchor_sample, bits, llr, 1024, NULL);
	struct hit_buf mh = { 0 };

	esb_scan_known_chase(bits, llr, mb_n, &scfg, &ka, 1, NULL, 0, 2, on_hit, &mh);
	assert(mh.count == 0);

	free(iq);
	free(bits);
	free(llr);
	printf("PASS test_mlse4_weak_signal_and_zero_false_positives\n");
}

int main(void)
{
	test_lpf_first_auto_gain_and_per_chain();
	test_cfo_refinement_dc_unbalanced();
	test_mlse4_weak_signal_and_zero_false_positives();
	printf("ALL esb_mlse_check TESTS PASSED\n");
	return 0;
}
