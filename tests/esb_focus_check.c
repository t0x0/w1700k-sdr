// SPDX-License-Identifier: MIT
/*
 * Deterministic ASAN+UBSAN C test suite for T1-03 (On-Demand ESB Weak-Signal Focus / Target Lock):
 *   1. Focus address/mode parser, 38/40-bit prefix match, narrowband plan selection
 *      (tight single-ch +2.5 MHz off DC 20 MHz / 40 Msps / trim31 / open_db=6.0,
 *      tight cluster <=16 MHz, above-ISM OOB cluster, medium 17..36 MHz 40 MHz / 80 Msps,
 *      wideband FHSS >80 MHz stays 320 MHz / 160 Msps), and 15 s auto watchdog.
 *   2. Cached-steering 2-RX MMSE-IRC (R_I + sigma^2 I)^{-1} h_S:
 *      verifies steering learning & RF-gen invalidation, SINR gain over BOTH MRC and blind
 *      w_perp IRC, and end-to-end weak GFSK recovery under directional interference.
 *   3. Selective baseband GFSK SIC:
 *      recovers a -15 dB co-linear target hidden under a strong co-channel ESB interferer
 *      at 8.0 Msps with 0 false positives.
 *   4. Chase-3 (M=16) strictly gated on locked target:
 *      recovers 3-bit payload errors ONLY on locked target (tagged repaired==3 & PCAP flags 0x40),
 *      0 repairs on unlocked addresses, 0 false positives on 200,000 random noise bits.
 *   5. esb-video 0x40 (ESBV_FLAG_REPAIRED) exact 4:2:0 Huffman MCU validation:
 *      accepts valid 0x40 row (chase3_accepted >= 1), rejects bad-flip 0x40 row without
 *      corrupting cached clean frame (chase3_rejected >= 1).
 */
#define _GNU_SOURCE
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esb.h"
#include "esbv.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* Deterministic xorshift64* PRNG + Box-Muller AWGN. */
static uint64_t g_rng = 0x9e3779b97f4a7c15ull;

static uint64_t rng_u64(void)
{
	uint64_t x = g_rng;

	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	g_rng = x;
	return x * 0x2545f4914f6cdd1dull;
}

static double rng_u01(void)
{
	return ((double)(rng_u64() >> 11) + 0.5) / 9007199254740992.0;
}

static cf rng_cgauss(double sigma_total)
{
	double u1 = rng_u01();
	double u2 = rng_u01();
	double r = sqrt(-2.0 * log(u1)) * (sigma_total / sqrt(2.0));
	double a = 2.0 * M_PI * u2;

	return (float)(r * cos(a)) + I * (float)(r * sin(a));
}

/* Exact BT=0.5 3-symbol Gaussian pulse GFSK modulator at 8.0 Msps with fractional start offset. */
static double ref_erfd(double x)
{
	return erf(x);
}

static int synth_gfsk_packet(const struct esb_packet *pkt, int sps, double h_mod,
			     double cfo_hz, double amp, double phi0, double tau_frac,
			     cf *out, int max_out)
{
	uint8_t bits[420];
	int nb = esb_packet_to_air_bits(pkt, bits, (int)sizeof(bits));

	assert(nb >= 48);
	int total = nb * sps;

	assert(total <= max_out);

	double g[3 * 32];
	const double k_erf = 2.66822313;
	const double half_n = 0.5 * (double)(3 * sps - 1);
	const double inv_sps = 1.0 / (double)sps;

	for (int i = 0; i < 3 * sps; i++) {
		double t = ((double)i - half_n - tau_frac) * inv_sps;

		g[i] = 0.5 * (ref_erfd(k_erf * (t + 0.5)) - ref_erfd(k_erf * (t - 0.5)));
	}
	double sum = 0.0;

	for (int j = 0; j < sps; j++)
		sum += g[j] + g[j + sps] + g[j + 2 * sps];
	double norm = (double)sps / sum;

	for (int i = 0; i < 3 * sps; i++)
		g[i] *= norm;

	const double *g_next = g;
	const double *g_cur = g + sps;
	const double *g_prev = g + 2 * sps;
	const double dev = M_PI * h_mod / (double)sps;
	const double cfo_rad = 2.0 * M_PI * cfo_hz / ESB_CHAN_FS_HZ;
	double ph = phi0;

	for (int k = 0; k < nb; k++) {
		double bp = (k > 0) ? (bits[k - 1] ? 1.0 : -1.0) : 0.0;
		double bc = bits[k] ? 1.0 : -1.0;
		double bn = (k + 1 < nb) ? (bits[k + 1] ? 1.0 : -1.0) : 0.0;

		for (int j = 0; j < sps; j++) {
			out[k * sps + j] = (float)(amp * cos(ph)) + I * (float)(amp * sin(ph));
			ph += dev * (bp * g_prev[j] + bc * g_cur[j] + bn * g_next[j]) + cfo_rad;
		}
	}
	/* 1-symbol TX carrier ramp-down tail (matches real nRF24 PA shutoff after final CRC bit). */
	for (int j = 0; j < sps && total + j < max_out; j++) {
		double w = 1.0 - (double)(j + 1) / (double)(sps + 1);

		out[total + j] = (float)(amp * w * cos(ph)) + I * (float)(amp * w * sin(ph));
		ph += cfo_rad;
	}
	return total;
}

static struct esb_packet make_esb_pkt(const uint8_t addr[5], const uint8_t *pay, int plen, int pid)
{
	struct esb_packet p;

	memset(&p, 0, sizeof(p));
	memcpy(p.addr, addr, 5);
	p.addr_len = 5;
	memcpy(p.payload, pay, (size_t)plen);
	p.payload_len = plen;
	p.pid = pid & 3;
	p.no_ack = 1;
	p.crc_len = 2;
	p.kind = ESB_ENHANCED;

	uint8_t body[512];
	int pos = 0;

	for (int i = 0; i < 5; i++)
		for (int b = 7; b >= 0; b--)
			body[pos++] = (uint8_t)((addr[i] >> b) & 1u);
	for (int b = 5; b >= 0; b--)
		body[pos++] = (uint8_t)((plen >> b) & 1u);
	body[pos++] = (uint8_t)((pid >> 1) & 1u);
	body[pos++] = (uint8_t)(pid & 1u);
	body[pos++] = 1u;
	for (int i = 0; i < plen; i++)
		for (int b = 7; b >= 0; b--)
			body[pos++] = (uint8_t)((pay[i] >> b) & 1u);
	p.crc = esb_crc16(body, pos);
	return p;
}

/* ---- Test 1: Focus Address Parser, Prefix Match, Narrowband Plan & Watchdog ------------------- */

static void test_focus_plan_and_watchdog(void)
{
	uint8_t addr[ESB_ADDR_MAX] = { 0 };
	int len = 0, pfx = 0;

	assert(esb_focus_parse_addr("e7d3f03577", addr, &len, &pfx) == 0);
	assert(len == 5 && addr[0] == 0xe7 && addr[4] == 0x77);
	assert(esb_focus_parse_addr("56:95:a9:a9:cc/38", addr, &len, &pfx) == 0);
	assert(len == 5 && pfx == 38 && addr[0] == 0x56 && addr[4] == 0xcc);

	/* 38-bit prefix matches cc..cf, rejects c8 and d0; 40-bit rejects cd. */
	const uint8_t p_cc[5] = { 0x56, 0x95, 0xa9, 0xa9, 0xcc };
	const uint8_t p_cf[5] = { 0x56, 0x95, 0xa9, 0xa9, 0xcf };
	const uint8_t p_d0[5] = { 0x56, 0x95, 0xa9, 0xa9, 0xd0 };

	assert(esb_focus_addr_match(p_cf, 5, p_cc, 5, 38) == 1);
	assert(esb_focus_addr_match(p_d0, 5, p_cc, 5, 38) == 0);
	assert(esb_focus_addr_match(p_cf, 5, p_cc, 5, 40) == 0);
	assert(esb_focus_addr_match(p_cc, 5, p_cc, 5, 40) == 1);

	/* Strict invalid address rejection. */
	assert(esb_focus_parse_addr("", addr, &len, &pfx) != 0);
	assert(esb_focus_parse_addr("aabb", addr, &len, &pfx) != 0);
	assert(esb_focus_parse_addr("aabbccddeeff", addr, &len, &pfx) != 0);
	assert(esb_focus_parse_addr("zz11223344", addr, &len, &pfx) != 0);
	assert(esb_focus_parse_addr("aa::bb:cc:dd", addr, &len, &pfx) != 0);
	assert(esb_focus_parse_addr("56:95:a9:a9:cc/32", addr, &len, &pfx) != 0);

	enum esb_focus_mode fm;

	assert(esb_focus_mode_parse("auto", &fm) == 0 && fm == ESB_FOCUS_AUTO);
	assert(esb_focus_mode_parse("narrow", &fm) == 0 && fm == ESB_FOCUS_NARROW);
	assert(esb_focus_mode_parse("wide", &fm) == 0 && fm == ESB_FOCUS_WIDE);
	assert(esb_focus_mode_parse("off", &fm) == 0 && fm == ESB_FOCUS_OFF);
	assert(esb_focus_mode_parse("bogus", &fm) != 0);

	/* Single-channel tight lock: +2.5 MHz off DC, 20 MHz filter + trim=31, 40 Msps, open_db=6.0. */
	struct esb_focus_plan plan;

	esb_focus_select_plan(ESB_FOCUS_AUTO, 1ull << 20, 0, ESB_LO_WIDE_HZ, 320, &plan);
	assert(plan.profile == ESB_FOCUS_PROF_TIGHT_20M);
	assert(plan.span_mhz == 0);
	assert(fabs(plan.lo_hz - 2422500000.0) < 1.0);
	assert(plan.filter_mhz == 20 && plan.use_trim31 == 1 && plan.rate_msps == 40);
	assert(fabsf(plan.open_db - 6.0f) < 1e-4f);

	/* Tight cluster <= 16 MHz above-ISM OOB (ch 105..120 -> span 15 MHz): 20 MHz / 40 Msps. */
	uint64_t hi_oob = (1ull << (105 - 64)) | (1ull << (120 - 64));

	esb_focus_select_plan(ESB_FOCUS_AUTO, 0, hi_oob, ESB_LO_WIDE_HZ, 320, &plan);
	assert(plan.profile == ESB_FOCUS_PROF_TIGHT_20M);
	assert(plan.span_mhz == 15);
	assert(fabs(plan.lo_hz - 2512500000.0) < 1.0);
	assert(plan.filter_mhz == 20 && plan.use_trim31 == 0 && plan.rate_msps == 40);

	/* Medium cluster 17..36 MHz (ch 10..42 -> span 32 MHz): 40 MHz / 80 Msps, LO nudged off integer MHz. */
	esb_focus_select_plan(ESB_FOCUS_AUTO, (1ull << 10) | (1ull << 42), 0, ESB_LO_WIDE_HZ, 320, &plan);
	assert(plan.profile == ESB_FOCUS_PROF_MED_40M);
	assert(plan.span_mhz == 32);
	assert(plan.filter_mhz == 40 && plan.rate_msps == 80 && plan.use_trim31 == 0);
	assert(fabs(plan.lo_hz - 2426500000.0) < 1.0);

	/* Wideband FHSS spanning > 80 MHz (ch 5..120 -> span 115 MHz): stays 320 MHz / 160 Msps (OOB safe!). */
	esb_focus_select_plan(ESB_FOCUS_AUTO, 1ull << 5, 1ull << (120 - 64), ESB_LO_WIDE_HZ, 320, &plan);
	assert(plan.profile == ESB_FOCUS_PROF_WIDE_160M);
	assert(plan.span_mhz == 115);
	assert(plan.filter_mhz == 320 && plan.rate_msps == 160);
	assert(fabs(plan.lo_hz - ESB_LO_WIDE_HZ) < 1.0);

	/* Explicit wide focus mode always keeps 320 MHz / 160 Msps. */
	esb_focus_select_plan(ESB_FOCUS_WIDE, 1ull << 20, 0, ESB_LO_WIDE_HZ, 320, &plan);
	assert(plan.profile == ESB_FOCUS_PROF_WIDE_160M);
	assert(plan.filter_mhz == 320 && plan.rate_msps == 160);

	/* 15 s auto watchdog trips only in auto mode after 15 s of silence; target hit resets. */
	struct esb_focus_watchdog wd;

	esb_focus_watchdog_init(&wd, ESB_FOCUS_AUTO, ESB_FOCUS_WATCHDOG_DEFAULT_MS);
	assert(esb_focus_watchdog_step(&wd, 10000, 0) == 0);
	assert(esb_focus_watchdog_step(&wd, 4000, 1) == 0);	/* target hit resets silence */
	assert(esb_focus_watchdog_step(&wd, 14000, 0) == 0);
	assert(esb_focus_watchdog_step(&wd, 1000, 0) == 1);	/* tripped at 15,000 ms */
	assert(wd.tripped == 1 && wd.active == 0);

	esb_focus_watchdog_init(&wd, ESB_FOCUS_NARROW, ESB_FOCUS_WATCHDOG_DEFAULT_MS);
	assert(esb_focus_watchdog_step(&wd, 60000, 0) == 0);	/* pinned narrow does not auto-trip */

	puts("PASS: test_focus_plan_and_watchdog");
}

/* ---- Test 2: Cached-Steering 2-RX MMSE-IRC (R_I + sigma^2 I)^{-1} h_S ------------------------ */

static double eval_sinr_db(cf w0, cf w1, cf hs0, cf hs1, double ps, cf hi0, cf hi1, double pi, double sigma2)
{
	cf gs = conjf(w0) * hs0 + conjf(w1) * hs1;
	cf gi = conjf(w0) * hi0 + conjf(w1) * hi1;
	double wn2 = (double)(crealf(w0) * crealf(w0) + cimagf(w0) * cimagf(w0) +
			      crealf(w1) * crealf(w1) + cimagf(w1) * cimagf(w1));
	double sig = ps * (double)(crealf(gs) * crealf(gs) + cimagf(gs) * cimagf(gs));
	double itf = pi * (double)(crealf(gi) * crealf(gi) + cimagf(gi) * cimagf(gi));
	double noi = sigma2 * wn2;

	return 10.0 * log10(sig / (itf + noi + 1e-20));
}

struct hit_box {
	int n;
	struct esb_packet pkts[8];
};

static void collect_hit(void *ctx, const struct esb_packet *p)
{
	struct hit_box *hb = ctx;

	if (hb->n < 8)
		hb->pkts[hb->n++] = *p;
}

static void test_mmse_irc_sinr_and_decode(void)
{
	const int N = 2048;
	cf *x0 = calloc((size_t)N, sizeof(cf));
	cf *x1 = calloc((size_t)N, sizeof(cf));
	cf *y = calloc((size_t)N, sizeof(cf));

	assert(x0 && x1 && y);

	/* 2a. Learn steering vector h_S from clean target burst + verify RF-gen invalidation. */
	const cf hs_true0 = 0.8f;
	const cf hs_true1 = 0.6f * cosf(1.1f) + I * (0.6f * sinf(1.1f));

	for (int i = 0; i < N; i++) {
		double ph = 0.13 * (double)i;
		cf s = cosf((float)ph) + I * sinf((float)ph);

		x0[i] = hs_true0 * s + rng_cgauss(0.05);
		x1[i] = hs_true1 * s + rng_cgauss(0.05);
	}
	struct esb_steering2 hs = { 0 };

	assert(esb_steering_estimate(x0, x1, N, 1u, &hs) == 1);
	assert(hs.valid == 1 && hs.rf_gen == 1u);
	cf hs_est0 = hs.h0_re + I * hs.h0_im;
	cf hs_est1 = hs.h1_re + I * hs.h1_im;
	cf dot = conjf(hs_est0) * hs_true0 + conjf(hs_est1) * hs_true1;
	float align = cabsf(dot);

	assert(align > 0.998f);

	/* Invalidation on LO/rate change (rf_gen = 2): steering resets cleanly to new channel. */
	const cf hs_new0 = 0.6f;
	const cf hs_new1 = -0.8f;

	for (int i = 0; i < N; i++) {
		double ph = 0.07 * (double)i;
		cf s = cosf((float)ph) + I * sinf((float)ph);

		x0[i] = hs_new0 * s + rng_cgauss(0.03);
		x1[i] = hs_new1 * s + rng_cgauss(0.03);
	}
	struct esb_steering2 hs2 = hs;

	assert(esb_steering_estimate(x0, x1, N, 2u, &hs2) == 1);
	assert(hs2.rf_gen == 2u && hs2.updates == 1);
	assert(fabsf(hs2.h1_re - (-0.8f)) < 0.03f);

	/* 2b. Verify MMSE-IRC beats BOTH MRC and Blind w_perp IRC in moderate correlated interference. */
	const cf hi0 = 0.70710678f;
	const cf hi1 = 0.70710678f * cosf(0.45f) + I * (0.70710678f * sinf(0.45f));
	const double ps = 1.0, pi = 2.0, sigma2 = 0.25;	/* SIR = -3 dB, SNR = +6 dB */

	struct esb_cov2 r_i = {
		.r00 = pi * (double)(crealf(hi0) * crealf(hi0) + cimagf(hi0) * cimagf(hi0)),
		.r11 = pi * (double)(crealf(hi1) * crealf(hi1) + cimagf(hi1) * cimagf(hi1)),
		.r01_re = pi * (double)(crealf(hi0) * crealf(hi1) + cimagf(hi0) * cimagf(hi1)),
		.r01_im = pi * (double)(cimagf(hi0) * crealf(hi1) - crealf(hi0) * cimagf(hi1)),
		.samples = 1,
	};
	struct esb_irc_weights w_mmse, w_blind;

	assert(esb_mmse_irc_solve(&r_i, sigma2, &hs, &w_mmse) == 1);
	esb_irc_solve(&r_i, NULL, &w_blind);

	double sinr_mmse = eval_sinr_db(w_mmse.w0_re + I * w_mmse.w0_im, w_mmse.w1_re + I * w_mmse.w1_im,
					hs_true0, hs_true1, ps, hi0, hi1, pi, sigma2);
	double sinr_mrc = eval_sinr_db(hs_true0, hs_true1, hs_true0, hs_true1, ps, hi0, hi1, pi, sigma2);
	double sinr_blind = eval_sinr_db(w_blind.w0_re + I * w_blind.w0_im, w_blind.w1_re + I * w_blind.w1_im,
					 hs_true0, hs_true1, ps, hi0, hi1, pi, sigma2);

	assert(sinr_mmse > sinr_mrc + 1.0);
	assert(sinr_mmse > sinr_blind + 0.5);

	/* 2c. End-to-end 8 Msps weak GFSK decode via MMSE-IRC under -14 dB SIR directional jammer. */
	const uint8_t tgt_addr[5] = { 0x56, 0x95, 0xa9, 0xa9, 0xcc };
	const uint8_t tgt_pay[16] = "MMSE-IRC-TARGET!";
	struct esb_packet tpkt = make_esb_pkt(tgt_addr, tgt_pay, 16, 1);
	cf *sig_iq = calloc((size_t)N, sizeof(cf));

	assert(sig_iq);
	int sig_n = synth_gfsk_packet(&tpkt, 4, 0.32, 25000.0, 0.20, 0.4, 0.0, sig_iq + 200, N - 200);

	assert(sig_n > 200);
	for (int i = 0; i < N; i++) {
		double jph = 0.21 * (double)i + 0.4 * sin(0.03 * (double)i);
		cf jam = 1.0f * (cosf((float)jph) + I * sinf((float)jph));	/* +14 dB over target */

		x0[i] = hs_true0 * sig_iq[i] + hi0 * jam + rng_cgauss(0.01);
		x1[i] = hs_true1 * sig_iq[i] + hi1 * jam + rng_cgauss(0.01);
	}

	struct esb_irc_info info;

	assert(esb_ddc_mmse_irc_combine(NULL, x0, x1, N, NULL, 1e-4, &hs, y, &info) == N);
	assert(info.applied == 1);

	float *freq = calloc((size_t)N, sizeof(float));
	float *pwr = calloc((size_t)N, sizeof(float));
	uint8_t *bits = calloc(1024, 1);

	assert(freq && pwr && bits);
	int nb = esb_demod_into(y, N, 4, freq, pwr, bits, 1024, NULL, NULL);
	struct esb_scan_cfg scfg;
	struct hit_box hb = { 0 };

	esb_scan_cfg_default(&scfg);
	assert(esb_scan(bits, nb, &scfg, collect_hit, &hb) == 1);
	assert(hb.n == 1 && memcmp(hb.pkts[0].addr, tgt_addr, 5) == 0);
	assert(hb.pkts[0].payload_len == 16 && memcmp(hb.pkts[0].payload, tgt_pay, 16) == 0);

	free(sig_iq);
	free(freq);
	free(pwr);
	free(bits);
	free(x0);
	free(x1);
	free(y);
	puts("PASS: test_mmse_irc_sinr_and_decode");
}

/* ---- Test 3: Selective Baseband GFSK SIC (-15 dB co-linear target under strong ESB) ----------- */

static void test_baseband_gfsk_sic(void)
{
	const int N = 2048;
	const uint8_t itf_addr[5] = { 0xe7, 0xd3, 0xf0, 0x35, 0x77 };
	const uint8_t itf_pay[24] = "STRONG-ESB-INTERFERER-01";
	const uint8_t tgt_addr[5] = { 0x56, 0x95, 0xa9, 0xa9, 0xcc };
	const uint8_t tgt_pay[16] = "WEAK-15DB-TARGET";
	struct esb_packet ipkt = make_esb_pkt(itf_addr, itf_pay, 24, 2);
	struct esb_packet tpkt = make_esb_pkt(tgt_addr, tgt_pay, 16, 3);

	cf *itf_iq = calloc((size_t)N, sizeof(cf));
	cf *tgt_iq = calloc((size_t)N, sizeof(cf));
	cf *mix = calloc((size_t)N, sizeof(cf));
	cf *res = calloc((size_t)N, sizeof(cf));
	float *freq = calloc((size_t)N, sizeof(float));
	float *pwr = calloc((size_t)N, sizeof(float));
	uint8_t *bits = calloc(1024, 1);

	assert(itf_iq && tgt_iq && mix && res && freq && pwr && bits);

	/* Strong interferer amp=1.0 (0 dB), fractional offset +0.35 sample, CFO +32 kHz, h=0.33.
	 * Weak co-linear target amp=0.1778 (-15.0 dB), completely overlapping in time & frequency! */
	int n_itf = synth_gfsk_packet(&ipkt, 4, 0.33, 32000.0, 1.0, 0.7, 0.35, itf_iq + 160, N - 160);
	int n_tgt = synth_gfsk_packet(&tpkt, 4, 0.32, -18000.0, 0.1778, -1.2, 0.10, tgt_iq + 240, N - 240);

	assert(n_itf > 400 && n_tgt > 300);

	for (int i = 0; i < N; i++)
		mix[i] = itf_iq[i] + tgt_iq[i] + rng_cgauss(0.008);

	/* Pass 1: standard demod decodes the strong interferer, NOT the -15 dB hidden target. */
	double mw = 0.0;
	float mp = 0.0f, pthr = 0.0f;
	int af = 0, al = 0, s_off = 0;
	int nf = esb_demod_prep(mix, N, freq, pwr, &mw, &mp, &pthr, &af, &al);
	int nb1 = esb_demod_slice(freq, pwr, nf, af, al, 4, mw, pthr, bits, 1024, &s_off);
	struct esb_scan_cfg scfg;
	struct hit_box hb1 = { 0 };

	esb_scan_cfg_default(&scfg);
	assert(esb_scan(bits, nb1, &scfg, collect_hit, &hb1) == 1);
	assert(memcmp(hb1.pkts[0].addr, itf_addr, 5) == 0);

	/* Run selective baseband GFSK SIC to subtract the decoded strong non-target ESB packet. */
	int approx_start = s_off + (hb1.pkts[0].bit_offset - 8) * 4;
	struct esb_sic_info sinfo;

	assert(esb_demod_gfsk_sic(mix, N, &hb1.pkts[0], 4, approx_start, mw, res, &sinfo) == 1);
	assert(sinfo.applied == 1);
	assert(sinfo.cancel_db >= 13.0f);

	/* Pass 2 on SIC residual: recovers the -15 dB co-linear target cleanly with 0 FPs! */
	int nb2 = esb_demod_into(res, N, 4, freq, pwr, bits, 1024, NULL, NULL);
	struct hit_box hb2 = { 0 };

	assert(esb_scan(bits, nb2, &scfg, collect_hit, &hb2) == 1);
	assert(hb2.n == 1 && memcmp(hb2.pkts[0].addr, tgt_addr, 5) == 0);
	assert(hb2.pkts[0].payload_len == 16 && memcmp(hb2.pkts[0].payload, tgt_pay, 16) == 0);

	/* Pure AWGN must NOT trigger SIC (0 FPs), and aliasing out == iq must be rejected. */
	assert(esb_demod_gfsk_sic(mix, N, &hb1.pkts[0], 4, approx_start, mw, mix, &sinfo) == 0);
	assert(sinfo.applied == 0);
	for (int i = 0; i < N; i++)
		mix[i] = rng_cgauss(0.1);
	assert(esb_demod_gfsk_sic(mix, N, &ipkt, 4, 160, 0.0, res, &sinfo) == 0);
	assert(sinfo.applied == 0);

	free(itf_iq);
	free(tgt_iq);
	free(mix);
	free(res);
	free(freq);
	free(pwr);
	free(bits);
	puts("PASS: test_baseband_gfsk_sic");
}

/* ---- Test 3b: End-to-End 1 Mbps esb_pipe GFSK SIC Non-Aliasing Regression -------------------- */

static uint32_t pack14_focus(float vi, float vq)
{
	int ii = (int)lrintf(vi);
	int iq = (int)lrintf(vq);

	if (ii > 8191) ii = 8191;
	else if (ii < -8192) ii = -8192;
	if (iq > 8191) iq = 8191;
	else if (iq < -8192) iq = -8192;
	return (((uint32_t)ii & 0x3fffu) << 16) | ((uint32_t)iq & 0x3fffu);
}

struct pipe_sic_cap {
	uint8_t want_addr[5];
	uint8_t want_pay[16];
	int target_hits;
	int other_hits;
};

static void on_pipe_sic_pkt(void *ctx, const uint8_t *rec, size_t len)
{
	struct pipe_sic_cap *c = ctx;

	/* PCAP record: 16B rec hdr + 18B ESB pseudo-header + payload */
	if (len < 16 + 18)
		return;
	const uint8_t *hdr = rec + 16;
	const uint8_t *pay = rec + 16 + 18;
	uint8_t alen = hdr[2];
	uint16_t plen = (uint16_t)(hdr[10] | ((uint16_t)hdr[11] << 8));

	if (alen == 5 && plen == 16 && len >= 16u + 18u + 16u &&
	    memcmp(hdr + 12, c->want_addr, 5) == 0 &&
	    memcmp(pay, c->want_pay, 16) == 0)
		c->target_hits++;
	else
		c->other_hits++;
}

static void mix_gfsk_1m_40msps(uint32_t *words, size_t n_words, double fs, double lo_hz,
			       int ch, size_t start_samp, const struct esb_packet *pkt,
			       double h_mod, double cfo_hz, double amp, double phi0)
{
	uint8_t bits[420];
	int nb = esb_packet_to_air_bits(pkt, bits, (int)sizeof(bits));

	assert(nb >= 48);
	const int sps = (int)lrint(fs / 1000000.0); /* 40 samples/symbol @ 40 Msps */
	const double f_ch = esb_channel_hz(ch) - lo_hz + cfo_hz;
	const double dev = M_PI * h_mod / (double)sps;
	const double w_ch = 2.0 * M_PI * f_ch / fs;
	double ph = phi0;

	/* BT=0.5 Gaussian pulse over 3 symbols at sps=40. */
	float g[3 * 40];
	const double alpha = 2.0 * M_PI * 0.5 / sqrt(2.0 * log(2.0));
	double sum = 0.0;

	for (int s = 0; s < 3; s++) {
		for (int j = 0; j < sps; j++) {
			double t = ((double)s - 1.0) + ((double)j + 0.5) / (double)sps - 0.5;
			double v = 0.5 * (erf(alpha * (t + 0.5)) - erf(alpha * (t - 0.5)));

			g[s * sps + j] = (float)v;
			sum += v;
		}
	}
	for (int i = 0; i < 3 * sps; i++)
		g[i] = (float)((double)g[i] * (double)sps / sum);

	for (int k = -2; k < nb + 2; k++) {
		double bp = (k - 1 >= 0 && k - 1 < nb) ? (bits[k - 1] ? 1.0 : -1.0) : 0.0;
		double bc = (k >= 0 && k < nb) ? (bits[k] ? 1.0 : -1.0) : 0.0;
		double bn = (k + 1 >= 0 && k + 1 < nb) ? (bits[k + 1] ? 1.0 : -1.0) : 0.0;

		for (int j = 0; j < sps; j++) {
			size_t idx = start_samp + (size_t)((k + 2) * sps + j);

			if (idx >= n_words)
				return;
			double env = 1.0;

			if (k < 0)
				env = (double)((k + 2) * sps + j) / (double)(2 * sps);
			else if (k >= nb)
				env = 1.0 - (double)((k - nb) * sps + j) / (double)(2 * sps);
			uint32_t old = words[idx];
			float oi = (float)((int32_t)(old << 2) >> 18);
			float oq = (float)((int32_t)(old << 18) >> 18);

			words[idx] = pack14_focus(oi + (float)(amp * env * cos(ph)),
						  oq + (float)(amp * env * sin(ph)));
			ph += dev * (bp * (double)g[2 * sps + j] +
				     bc * (double)g[1 * sps + j] +
				     bn * (double)g[0 * sps + j]) + w_ch;
		}
	}
}

static void test_pipe_1m_sic_non_aliasing(void)
{
	/* Exercises real esb_pipe -> focus_heavy_post_pass() -> esb_demod_gfsk_sic(..., w->iq2) ->
	 * demod_and_scan(..., w->iq2) -> esb_demod_prefilter(..., w->iq_filt) at 1 Mbps (sps=8). */
	const double fs = 40000000.0;
	const double lo = 2442500000.0;
	const int ch = 40; /* -2.5 MHz off LO */
	const uint32_t active_slices = 460; /* ~23.5 ms */
	const uint32_t n_slices = active_slices + 128;
	const size_t n_words = (size_t)n_slices * ESB_SLICE_SAMPLES;

	uint32_t *words = calloc(n_words, sizeof(*words));
	uint32_t *ctrl = calloc(n_slices, sizeof(*ctrl));

	assert(words && ctrl);
	for (uint32_t s = 0; s < n_slices; s++)
		ctrl[s] = ((uint32_t)ESB_SLICE_BYTES << 16);
	for (size_t i = 0; i < n_words; i++) {
		cf n = rng_cgauss(12.0);

		words[i] = pack14_focus(crealf(n), cimagf(n));
	}

	const uint8_t itf_addr[5] = { 0xE7, 0x11, 0x22, 0x33, 0x44 };
	const uint8_t tgt_addr[5] = { 0xC2, 0x55, 0x66, 0x77, 0x88 };
	uint8_t itf_pay[24], tgt_pay[16];

	for (int i = 0; i < 24; i++)
		itf_pay[i] = (uint8_t)(0x41 + i);
	for (int i = 0; i < 16; i++)
		tgt_pay[i] = (uint8_t)(0xC0 + i);

	struct esb_packet ipkt = make_esb_pkt(itf_addr, itf_pay, 24, 1);
	struct esb_packet tpkt = make_esb_pkt(tgt_addr, tgt_pay, 16, 2);

	/* Put overlapping burst around t = 16.0 ms (well after noise floor settles). */
	size_t st_itf = (size_t)llround(0.0160 * fs);
	size_t st_tgt = (size_t)llround(0.01604 * fs);

	mix_gfsk_1m_40msps(words, n_words, fs, lo, ch, st_itf, &ipkt, 0.32, 12000.0, 1600.0, 0.4);
	mix_gfsk_1m_40msps(words, n_words, fs, lo, ch, st_tgt, &tpkt, 0.32, -8000.0, 285.0, -0.9);

	uint64_t comp = active_slices;
	struct esb_ring_view view = {
		.completed = &comp,
		.ctrl = ctrl,
		.slices = (const uint8_t *)words,
		.n_slices = n_slices,
		.slots = 0,
		.final = 1,
		.dual_rx = 0,
	};
	struct esb_pipe_cfg pcfg;

	memset(&pcfg, 0, sizeof(pcfg));
	pcfg.fs = fs;
	pcfg.lo_hz = lo;
	pcfg.band_ch_min = ch;
	pcfg.band_ch_max = ch;
	pcfg.band_ch_strict = 1;
	pcfg.workers = 1;
	pcfg.pump_cpu = -1;
	pcfg.follow = 0;
	pcfg.rate_mask = ESB_RATE_MASK_1M;
	esb_scan_cfg_default(&pcfg.scan);
	esb_track_cfg_default(&pcfg.track);
	pcfg.include_payload = 1;
	pcfg.open_db = 6.0f;
	pcfg.strong_db = 14.0f;
	pcfg.drop_s = 1e9;

	struct pipe_sic_cap cap;

	memset(&cap, 0, sizeof(cap));
	memcpy(cap.want_addr, tgt_addr, 5);
	memcpy(cap.want_pay, tgt_pay, 16);

	struct esb_pipe *pipe = esb_pipe_new(&pcfg, &view, on_pipe_sic_pkt, NULL, &cap);

	assert(pipe != NULL);
	struct esb_focus_target ft;

	memset(&ft, 0, sizeof(ft));
	ft.active = 1;
	memcpy(ft.addr, tgt_addr, 5);
	ft.addr_len = 5;
	ft.prefix_bits = 40;
	ft.mode = ESB_FOCUS_AUTO;
	esb_pipe_set_focus(pipe, &ft);

	assert(esb_pipe_start(pipe, 0, 1000000000ull) == 0);
	esb_pipe_drain(pipe, active_slices);

	struct esb_pipe_stats st;

	esb_pipe_stats(pipe, &st);
	assert(st.sic_attempts >= 1);
	assert(st.sic_recovered >= 1);
	assert(cap.target_hits >= 1);

	esb_pipe_free(pipe);
	free(ctrl);
	free(words);
	puts("PASS: test_pipe_1m_sic_non_aliasing");
}

/* ---- Test 4: Chase-3 (M=16) Strictly Gated on Locked Target + 0x40 Flag ---------------------- */

static void test_chase3_locked_target_gating(void)
{
	const uint8_t tgt_addr[5] = { 0x56, 0x95, 0xa9, 0xa9, 0xcc };
	uint8_t pay[32];

	for (int i = 0; i < 32; i++)
		pay[i] = (uint8_t)(0x20 + i * 3);
	struct esb_packet pkt = make_esb_pkt(tgt_addr, pay, 32, 1);

	uint8_t bits[512];
	float llr[512];
	int nb = esb_packet_to_air_bits(&pkt, bits, (int)sizeof(bits));

	assert(nb == 8 + 40 + 9 + 256 + 16);
	for (int i = 0; i < nb; i++)
		llr[i] = bits[i] ? 6.0f : -6.0f;

	/* Inject 3 bit errors in payload and mark 15 bits (including the 3 flipped ones) low-confidence. */
	int flips[3] = { 8 + 40 + 9 + 17, 8 + 40 + 9 + 113, 8 + 40 + 9 + 229 };

	for (int f = 0; f < 3; f++) {
		bits[flips[f]] ^= 1u;
		llr[flips[f]] = bits[flips[f]] ? 0.15f : -0.15f;
	}
	for (int k = 0; k < 12; k++) {
		int pos = 8 + 40 + 9 + 4 + k * 19;

		if (pos != flips[0] && pos != flips[1] && pos != flips[2])
			llr[pos] = bits[pos] ? 0.35f : -0.35f;
	}

	struct esb_scan_cfg scfg;
	struct hit_box hb = { 0 };

	esb_scan_cfg_default(&scfg);
	/* Clean scan must reject 3-bit corrupted frame. */
	assert(esb_scan(bits, nb, &scfg, collect_hit, &hb) == 0);

	/* Unlocked known address (max_chase=2) must NOT recover 3-bit errors. */
	struct esb_known_addr ka = { 0 };

	memcpy(ka.addr, tgt_addr, 5);
	ka.addr_len = 5;
	ka.kind = ESB_ENHANCED;
	ka.payload_len = 32;
	ka.max_chase = 2;

	memset(&hb, 0, sizeof(hb));
	assert(esb_scan_known_chase(bits, llr, nb, &scfg, &ka, 1, NULL, 0, 2, collect_hit, &hb) == 0);
	assert(esb_scan_known_chase(bits, llr, nb, &scfg, &ka, 1, NULL, 0, 3, collect_hit, &hb) == 0);

	/* Locked target (max_chase=3) MUST recover exact 3-bit corrupted packet, tagged repaired==3! */
	ka.max_chase = 3;
	memset(&hb, 0, sizeof(hb));
	assert(esb_scan_known_chase(bits, llr, nb, &scfg, &ka, 1, NULL, 0, 3, collect_hit, &hb) == 1);
	assert(hb.n == 1 && hb.pkts[0].repaired == 3);
	assert(memcmp(hb.pkts[0].addr, tgt_addr, 5) == 0);
	assert(hb.pkts[0].payload_len == 32 && memcmp(hb.pkts[0].payload, pay, 32) == 0);

	/* Verify PCAP record carries flags |= 0x40 (FlagRepaired). */
	uint8_t rec[ESB_CAP_RECORD_MAX];
	struct esb_rx_meta meta = { .t_ns = 1000000000ull, .channel = 20, .rate_bps = 2000000,
				    .rssi_dbm = -72.0f, .noise_dbm = -95.0f, .have_dbm = 1 };
	size_t rlen = esb_cap_record(rec, &hb.pkts[0], &meta, 1);

	assert(rlen == 16 + ESB_PCAP_HDR_LEN + 32);
	assert((rec[16 + 3] & 0x40u) != 0);

	/* 200,000 bits of random noise under Chase-3 (M=16) must produce ZERO false positives. */
	const int NOISE_BITS = 200000;
	uint8_t *nbits = malloc((size_t)NOISE_BITS);
	float *nllr = malloc((size_t)NOISE_BITS * sizeof(float));

	assert(nbits && nllr);
	for (int i = 0; i < NOISE_BITS; i++) {
		uint8_t b = (uint8_t)(rng_u64() & 1u);

		nbits[i] = b;
		nllr[i] = (b ? 1.0f : -1.0f) * (float)(0.05 + rng_u01() * 3.0);
	}
	memset(&hb, 0, sizeof(hb));
	assert(esb_scan_known_chase(nbits, nllr, NOISE_BITS, &scfg, &ka, 1, NULL, 0, 3, collect_hit, &hb) == 0);
	assert(hb.n == 0);

	free(nbits);
	free(nllr);
	puts("PASS: test_chase3_locked_target_gating");
}

/* ---- Test 5: esb-video 0x40 MCU-Validated Accept & Corrupt-Flip Reject ------------------------ */

static void build_video_scan(uint8_t *out, size_t *out_len, int corrupt_row3)
{
	/* 17 rows x 30 MCUs/row (480x272), each clean MCU = {0x28, 0xA2, 0x8A, 0x00} (120 B/row). */
	static const uint8_t hdr10[10] = { 0x5a, 0x5a, 0x5a, 0x5a, 0x45, 0xba, 0x00, 0xff, 0xf0, 0xc3 };
	static const uint8_t mcu4[4] = { 0x28, 0xa2, 0x8a, 0x00 };
	size_t pos = 0;

	memcpy(out + pos, hdr10, 10);
	pos += 10;
	for (int r = 0; r < 17; r++) {
		if (r > 0) {
			out[pos++] = 0xff;
			out[pos++] = (uint8_t)(0xd0 + ((r - 1) % 8));
		}
		for (int m = 0; m < 30; m++) {
			memcpy(out + pos, mcu4, 4);
			if (corrupt_row3 && r == 3 && m == 10) {
				/* Simulate a bad Chase-3 flip corrupting Huffman bitstream -> wrong MCU count/invalid! */
				out[pos + 0] = 0xff;
				out[pos + 1] = 0xfe;
				out[pos + 2] = 0x7f;
				out[pos + 3] = 0xfe;
			}
			pos += 4;
		}
	}
	out[pos++] = 0xff;
	out[pos++] = 0xd9;
	*out_len = pos;
}

static void feed_video_frame(struct esbv_video_stream *vs, const uint8_t *scan, size_t scan_len,
			     double base_ts, int repaired_pkt_idx)
{
	int npkts = (int)((scan_len + 30) / 31);

	for (int i = 0; i < npkts; i++) {
		struct esbv_packet p;

		memset(&p, 0, sizeof(p));
		p.timestamp = base_ts + (double)i * 0.000161;
		p.received_at_ms = (int64_t)(p.timestamp * 1000.0);
		p.channel = 20;
		p.addr_len = 5;
		p.flags = (uint8_t)(ESBV_FLAG_CRC16 | ESBV_FLAG_ESB | ESBV_FLAG_HAVE_DBM | ESBV_FLAG_VIDEO257 |
				    (i == repaired_pkt_idx ? ESBV_FLAG_REPAIRED : 0u));
		p.crc_ok = 1;
		p.repaired = (i == repaired_pkt_idx) ? 1 : 0;
		p.is_esb = 1;
		p.rate_2mbps = 1;
		p.payload_len = 32;
		p.stored_payload_len = 32;
		p.payload[0] = (uint8_t)(1 + (i % 254));
		size_t off = (size_t)i * 31;
		size_t rem = scan_len > off ? scan_len - off : 0;

		if (rem > 31)
			rem = 31;
		if (rem > 0)
			memcpy(p.payload + 1, scan + off, rem);
		esbv_video_stream_ingest(vs, &p);
	}
}

static void test_esb_video_repaired_mcu_validation(void)
{
	struct esbv_video_stream *vs = esbv_video_stream_new("56:95:a9:a9:cc/38",
							     esbv_video_default_params(),
							     NULL, NULL);

	assert(vs != NULL);
	uint8_t scan_ok[4096], scan_bad[4096];
	size_t len_ok = 0, len_bad = 0;

	build_video_scan(scan_ok, &len_ok, 0);
	build_video_scan(scan_bad, &len_bad, 1);

	/* Frame 1: valid 0x40 repaired packet inside row 3 (pkt idx 14) -> MUST be accepted! */
	feed_video_frame(vs, scan_ok, len_ok, 100.0, 14);
	esbv_video_stream_flush(vs);

	struct esbv_video_stats st;

	esbv_video_stream_stats(vs, &st);
	assert(st.frames_decoded == 1);
	assert(st.chase3_accepted == 1);
	assert(st.chase3_rejected == 0);

	uint8_t *jpg1 = NULL;
	size_t jpg1_len = 0;

	assert(esbv_video_stream_latest_frame(vs, NULL, &jpg1, &jpg1_len, NULL) == 1);
	assert(jpg1 != NULL && jpg1_len > 1000 && jpg1[0] == 0xff && jpg1[1] == 0xd8);
	assert(jpg1[jpg1_len - 2] == 0xff && jpg1[jpg1_len - 1] == 0xd9);

	/* Frame 2: corrupted 0x40 repaired packet in row 3 -> MUST be rejected without corrupting JPEG! */
	feed_video_frame(vs, scan_bad, len_bad, 101.0, 14);
	esbv_video_stream_flush(vs);

	esbv_video_stream_stats(vs, &st);
	assert(st.chase3_accepted == 1);
	assert(st.chase3_rejected == 1);

	uint8_t *jpg2 = NULL;
	size_t jpg2_len = 0;

	assert(esbv_video_stream_latest_frame(vs, NULL, &jpg2, &jpg2_len, NULL) == 1);
	/* Cached clean row 3 from Frame 1 must survive byte-for-byte untouched! */
	assert(jpg2_len == jpg1_len && memcmp(jpg1, jpg2, jpg1_len) == 0);

	free(jpg1);
	free(jpg2);
	esbv_video_stream_free(vs);
	puts("PASS: test_esb_video_repaired_mcu_validation");
}

int main(void)
{
	test_focus_plan_and_watchdog();
	test_mmse_irc_sinr_and_decode();
	test_baseband_gfsk_sic();
	test_pipe_1m_sic_non_aliasing();
	test_chase3_locked_target_gating();
	test_esb_video_repaired_mcu_validation();
	puts("ALL esb_focus_check TESTS PASSED");
	return 0;
}
