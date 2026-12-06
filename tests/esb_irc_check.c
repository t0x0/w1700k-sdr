// SPDX-License-Identifier: MIT
/* C11 ASAN+UBSAN unit tests for T1-01 (64-Tap fir20 + Blind 2-RX Orthogonal-Complement IRC):
 *   1. 64-tap fir20 symmetry, Q15 overflow safety, passband flatness (< 0.5 dB over 0..700 kHz),
 *      stopband rejection (>= 60 dB at +-2 MHz..10 MHz), and end-to-end 160->8 Msps CW rejection.
 *   2. Exact 2x2 Hermitian eigensolver (esb_irc_solve): unit norm, exact orthogonality w_perp^H u_I = 0,
 *      both r00>=r11 and r11>r00 regimes, pre-burst covariance preference, and isotropic fallback.
 *   3. Synthetic dual-RX weak ESB packets buried under +20 dB spatially-distinct co-channel AND
 *      adjacent (+1 MHz) interferers at 160 Msps & 80 Msps: standard MRC fails (0%), Blind 2-RX
 *      w_perp IRC retry recovers 100% with zero false positives (exercising c8 cache reuse).
 *   4. Adjacent +2 MHz +30 dB blocker rejected directly by 64-tap fir20 in Pass 1 (100% recovery).
 *   5. Pure interferer (no target) produces low residual power and 0 false positives.
 *   6. Zero regression on clean single-RX (2M/1M/250k) and clean dual-RX (MRC + batched) bursts. */
#define _GNU_SOURCE
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esb.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static uint32_t rng_state = 0x12345678u;

static uint32_t rng_u32(void)
{
	uint32_t x = rng_state;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	rng_state = x;
	return x;
}

static float rand_uniform(void)
{
	return (float)(rng_u32() >> 8) * (1.0f / 16777216.0f);
}

static void rand_gauss2(float *g0, float *g1)
{
	float u1 = rand_uniform();
	float u2 = rand_uniform();

	if (u1 < 1e-6f)
		u1 = 1e-6f;
	float r = sqrtf(-2.0f * logf(u1));
	float a = 2.0f * (float)M_PI * u2;

	*g0 = r * cosf(a);
	*g1 = r * sinf(a);
}

static uint32_t pack_iq14(float vi, float vq)
{
	int32_t qi = (int32_t)lrintf(vi * 8191.0f);
	int32_t qq = (int32_t)lrintf(vq * 8191.0f);

	if (qi > 8191) qi = 8191;
	if (qi < -8192) qi = -8192;
	if (qq > 8191) qq = 8191;
	if (qq < -8192) qq = -8192;
	return (((uint32_t)qi & 0x3fffu) << 16) | ((uint32_t)qq & 0x3fffu);
}

static void push_byte_msb(uint8_t *dst, int *pos, uint8_t b)
{
	for (int k = 7; k >= 0; k--)
		dst[(*pos)++] = (uint8_t)((b >> k) & 1u);
}

static int build_esb_frame(uint8_t *bits, const uint8_t *addr, int addr_len,
			   const uint8_t *payload, int plen, int pid, int no_ack)
{
	int n = 0;
	uint8_t pre = (addr[0] & 0x80u) ? 0xAAu : 0x55u;

	push_byte_msb(bits, &n, pre);
	int body_start = n;

	for (int i = 0; i < addr_len; i++)
		push_byte_msb(bits, &n, addr[i]);
	for (int k = 5; k >= 0; k--)
		bits[n++] = (uint8_t)((plen >> k) & 1);
	bits[n++] = (uint8_t)((pid >> 1) & 1);
	bits[n++] = (uint8_t)(pid & 1);
	bits[n++] = (uint8_t)(no_ack & 1);
	for (int i = 0; i < plen; i++)
		push_byte_msb(bits, &n, payload[i]);
	uint16_t crc = esb_crc16(bits + body_start, n - body_start);

	push_byte_msb(bits, &n, (uint8_t)(crc >> 8));
	push_byte_msb(bits, &n, (uint8_t)(crc & 0xffu));
	return n;
}

/* Synthesize BT=0.5 GFSK baseband waveform at capture rate `fs`. */
static cf *synth_gfsk(const uint8_t *bits, int nbits, double fs, int rate_bps, double dev_hz, int *out_len)
{
	int sps = (int)llround(fs / (double)rate_bps);
	int pad = 2 * sps;
	int n = nbits * sps + 2 * pad;
	float *nrz = calloc((size_t)n, sizeof(float));
	cf *iq = malloc((size_t)n * sizeof(cf));

	assert(nrz && iq);
	for (int b = 0; b < nbits; b++) {
		float v = bits[b] ? 1.0f : -1.0f;

		for (int k = 0; k < sps; k++)
			nrz[pad + b * sps + k] = v;
	}
	/* Simple 2-pass boxcar approximation of BT=0.5 Gaussian (exact for unit-test GFSK). */
	float *tmp = calloc((size_t)n, sizeof(float));

	assert(tmp);
	int half = sps / 2;

	if (half < 1)
		half = 1;
	double acc = 0.0;

	for (int i = 0; i < n; i++) {
		int lo = i - half, hi = i + half;

		if (i == 0) {
			acc = 0.0;
			for (int k = 0; k <= hi && k < n; k++)
				acc += nrz[k];
		} else {
			if (lo - 1 >= 0)
				acc -= nrz[lo - 1];
			if (hi < n)
				acc += nrz[hi];
		}
		tmp[i] = (float)(acc / (double)(2 * half + 1));
	}
	double ph = 0.0;
	const double kph = 2.0 * M_PI * dev_hz / fs;

	for (int i = 0; i < n; i++) {
		ph += kph * (double)tmp[i];
		iq[i] = (float)cos(ph) + I * (float)sin(ph);
	}
	free(nrz);
	free(tmp);
	*out_len = n;
	return iq;
}

struct synth_ring {
	uint64_t completed;
	uint32_t *ctrl;
	uint8_t *slices;
	struct esb_ring_view view;
	int n_slices;
	int dual_rx;
	int n_time;
};

static void synth_ring_init(struct synth_ring *r, int data_slices, int dual_rx)
{
	int alloc_slices = data_slices + 72;	/* exceed esb_ring_slice() 64-slice safety guard */

	memset(r, 0, sizeof(*r));
	r->n_slices = data_slices;
	r->dual_rx = dual_rx;
	r->n_time = data_slices * (dual_rx ? (ESB_SLICE_SAMPLES / 2) : ESB_SLICE_SAMPLES);
	r->completed = (uint64_t)data_slices;
	r->ctrl = calloc((size_t)alloc_slices, sizeof(uint32_t));
	r->slices = calloc((size_t)alloc_slices, ESB_SLICE_BYTES);
	assert(r->ctrl && r->slices);
	for (int i = 0; i < data_slices; i++)
		r->ctrl[i] = (uint32_t)ESB_SLICE_BYTES << 16;
	r->view = (struct esb_ring_view){
		.completed = &r->completed,
		.ctrl = r->ctrl,
		.slices = r->slices,
		.n_slices = (uint32_t)alloc_slices,
		.slots = 0,
		.final = 1,
		.dual_rx = dual_rx,
	};
}

static void synth_ring_free(struct synth_ring *r)
{
	free(r->ctrl);
	free(r->slices);
}

static void pack_single_ring(struct synth_ring *r, const cf *p0)
{
	uint32_t *words = (uint32_t *)(void *)r->slices;

	for (int i = 0; i < r->n_time; i++)
		words[i] = pack_iq14(crealf(p0[i]), cimagf(p0[i]));
}

static void pack_dual_ring(struct synth_ring *r, const cf *p0, const cf *p1)
{
	uint32_t *words = (uint32_t *)(void *)r->slices;

	assert((r->n_time & 1) == 0);
	for (int i = 0; i < r->n_time; i += 2) {
		int bi = (i >> 1) * 4;

		words[bi + 0] = pack_iq14(crealf(p0[i + 0]), cimagf(p0[i + 0]));
		words[bi + 1] = pack_iq14(crealf(p0[i + 1]), cimagf(p0[i + 1]));
		words[bi + 2] = pack_iq14(crealf(p1[i + 0]), cimagf(p1[i + 0]));
		words[bi + 3] = pack_iq14(crealf(p1[i + 1]), cimagf(p1[i + 1]));
	}
}

struct pkt_collect {
	struct esb_packet pkts[16];
	int n;
};

static void collect_cb(void *ctx, const struct esb_packet *p)
{
	struct pkt_collect *c = ctx;

	if (c->n < 16)
		c->pkts[c->n++] = *p;
}

static int demod_scan_iq(const cf *iq, int nsamp, int sps, struct pkt_collect *out)
{
	out->n = 0;
	if (nsamp < 64)
		return 0;
	float *freq = malloc((size_t)nsamp * sizeof(float));
	float *pwr = malloc((size_t)nsamp * sizeof(float));
	uint8_t *bits = malloc(16384);
	float *llr = malloc(16384 * sizeof(float));

	assert(freq && pwr && bits && llr);
	double mean_w = 0.0;
	float mean_p = 0.0f, p_thr = 0.0f;
	int af = 0, al = 0;
	int nf = esb_demod_prep(iq, nsamp, freq, pwr, &mean_w, &mean_p, &p_thr, &af, &al);

	if (nf >= 40 * sps) {
		struct esb_scan_cfg scfg;

		esb_scan_cfg_default(&scfg);
		if (sps == 4) {
			int nbits = esb_demod_slice_soft(freq, pwr, nf, af, al, sps, mean_w, p_thr,
							 bits, llr, 16384, NULL);

			if (nbits >= 40)
				esb_scan(bits, nbits, &scfg, collect_cb, out);
		} else {
			cf *filt = malloc((size_t)nsamp * sizeof(cf));
			float *ff = malloc((size_t)nsamp * sizeof(float));
			float *fp = malloc((size_t)nsamp * sizeof(float));

			assert(filt && ff && fp);
			if (esb_demod_prefilter(iq, nsamp, mean_w, sps, filt) > 0) {
				double fmw = 0.0;
				float fmp = 0.0f, fpthr = 0.0f;
				int faf = 0, fal = 0;
				int fnf = esb_demod_prep(filt, nsamp, ff, fp, &fmw, &fmp, &fpthr, &faf, &fal);

				if (fnf >= 40 * sps) {
					int nbits = esb_demod_slice_soft(ff, fp, fnf, faf, fal, sps, fmw, fpthr,
									 bits, llr, 16384, NULL);

					if (nbits >= 40)
						esb_scan(bits, nbits, &scfg, collect_cb, out);
				}
			}
			free(filt);
			free(ff);
			free(fp);
		}
	}
	free(freq);
	free(pwr);
	free(bits);
	free(llr);
	return out->n;
}

/* ---- Test 1: 64-tap fir20 frequency response & symmetry ----------------------------------------- */

static void test_fir20_64tap_response(void)
{
	struct synth_ring r;

	synth_ring_init(&r, 16, 0);
	struct esb_ddc *d = esb_ddc_new(&r.view, ESB_DEFAULT_FS, ESB_DEFAULT_LO_HZ);

	assert(d != NULL);
	for (int ph = 0; ph < ESB_FIR20_PHASES; ph++) {
		int16_t taps[ESB_FIR20_TAPS];
		int nt = esb_ddc_fir20_taps(d, ph, taps, ESB_FIR20_TAPS);

		assert(nt == 64);
		/* Exact linear-phase symmetry check. */
		if (ph == 0) {
			assert(taps[63] == 0);
			for (int k = 1; k <= 31; k++)
				assert(taps[31 - k] == taps[31 + k]);
		} else {
			for (int k = 0; k < 32; k++)
				assert(taps[k] == taps[63 - k]);
		}
		/* Overflow safety: max int32 accumulator must stay well below INT32_MAX. */
		int64_t l1 = 0;

		for (int i = 0; i < 64; i++)
			l1 += llabs((int64_t)taps[i]);
		assert(l1 * 32768ll < (int64_t)INT32_MAX);

		/* Evaluate frequency response on dense 0..10 MHz grid (fs = 20 MHz). */
		double max_pb_rip = 0.0;
		double max_sb_db = -200.0;
		double at_2m_db = 0.0;

		for (int fi = 0; fi <= 2000; fi++) {
			double f_hz = (double)fi * 5000.0;	/* 5 kHz steps */
			double w = 2.0 * M_PI * f_hz / 20000000.0;
			double re = 0.0, im = 0.0;

			for (int i = 0; i < 64; i++) {
				double h = (double)taps[i] / 32767.0;

				re += h * cos(w * (double)i);
				im -= h * sin(w * (double)i);
			}
			double mag = hypot(re, im);
			double db = 20.0 * log10(mag > 1e-12 ? mag : 1e-12);

			if (f_hz <= 700000.0) {
				if (fabs(db) > max_pb_rip)
					max_pb_rip = fabs(db);
			}
			if (fabs(f_hz - 2000000.0) < 1.0)
				at_2m_db = db;
			if (f_hz >= 2000000.0 && db > max_sb_db)
				max_sb_db = db;
		}
		printf("  fir20 ph%d (64-tap): pb_ripple(0..700k)=%.3f dB, @2.0MHz=%.1f dB, max_sb(>=2.0MHz)=%.1f dB\n",
		       ph, max_pb_rip, at_2m_db, max_sb_db);
		assert(max_pb_rip < 0.5);
		assert(at_2m_db <= -65.0);
		assert(max_sb_db <= -65.0);
	}

	/* End-to-end 160 Msps -> 8.0 Msps CW tone rejection at +2.0 MHz vs 0.0 MHz. */
	cf *p0 = calloc((size_t)r.n_time, sizeof(cf));

	assert(p0 != NULL);
	const int ch = 40;
	const double f_ch = esb_channel_hz(ch) - ESB_DEFAULT_LO_HZ;
	const double f_adj = f_ch + 2000000.0;

	/* Measure in-band 0 MHz power. */
	for (int i = 0; i < r.n_time; i++) {
		double ph = 2.0 * M_PI * (f_ch / ESB_DEFAULT_FS) * (double)i;

		p0[i] = 0.25f * ((float)cos(ph) + I * (float)sin(ph));
	}
	pack_single_ring(&r, p0);
	cf *out = malloc(4096 * sizeof(cf));

	assert(out != NULL);
	int n_in = esb_ddc_extract(d, ch, 1000, r.n_time - 1000, 0.0f, 0.0f, out, 4096, NULL);

	assert(n_in > 200);
	double p_in = 0.0;

	for (int i = 64; i < n_in - 64; i++)
		p_in += (double)(crealf(out[i]) * crealf(out[i]) + cimagf(out[i]) * cimagf(out[i]));
	p_in /= (double)(n_in - 128);

	/* Measure +2.0 MHz out-of-band power. */
	for (int i = 0; i < r.n_time; i++) {
		double ph = 2.0 * M_PI * (f_adj / ESB_DEFAULT_FS) * (double)i;

		p0[i] = 0.25f * ((float)cos(ph) + I * (float)sin(ph));
	}
	pack_single_ring(&r, p0);
	int n_out = esb_ddc_extract(d, ch, 1000, r.n_time - 1000, 0.0f, 0.0f, out, 4096, NULL);

	assert(n_out > 200);
	double p_out = 0.0;

	for (int i = 64; i < n_out - 64; i++)
		p_out += (double)(crealf(out[i]) * crealf(out[i]) + cimagf(out[i]) * cimagf(out[i]));
	p_out /= (double)(n_out - 128);

	double rej_db = 10.0 * log10(p_in / (p_out + 1e-18));

	printf("  end-to-end 160->8 Msps DDC +2.0 MHz CW rejection: %.1f dB\n", rej_db);
	assert(rej_db >= 65.0);

	free(out);
	free(p0);
	esb_ddc_free(d);
	synth_ring_free(&r);
}

/* ---- Test 2: esb_irc_solve mathematical & fallback invariants --------------------------------- */

static void test_irc_solve_invariants(void)
{
	/* Case A (r00 >= r11) and Case B (r11 > r00) with strong rank-1 interferer + isotropic AWGN. */
	const struct { double a0, a1, phi; } cases[] = {
		{ 1.5, 0.8,  0.73 },
		{ 0.6, 1.8, -1.95 },
		{ 1.0, 1.0,  2.41 },
		{ 2.0, 0.0,  0.00 },
		{ 0.0, 2.0,  0.00 },
	};

	for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
		double a0 = cases[ci].a0, a1 = cases[ci].a1, phi = cases[ci].phi;
		double h0r = a0, h0i = 0.0;
		double h1r = a1 * cos(phi), h1i = a1 * sin(phi);
		double sig2 = 0.05;
		/* R = h_I h_I^H + sig2 * I (eigenvectors must be 100% invariant to sig2 * I!) */
		struct esb_cov2 cov = {
			.r00 = (h0r * h0r + h0i * h0i + sig2) * 1000.0,
			.r11 = (h1r * h1r + h1i * h1i + sig2) * 1000.0,
			.r01_re = (h0r * h1r + h0i * h1i) * 1000.0,
			.r01_im = (h0i * h1r - h0r * h1i) * 1000.0,
			.samples = 1000,
		};
		struct esb_irc_weights w;

		esb_irc_solve(&cov, NULL, &w);
		assert(w.valid == 1);
		double u_nrm = hypot(hypot(w.u0_re, w.u0_im), hypot(w.u1_re, w.u1_im));
		double w_nrm = hypot(hypot(w.w0_re, w.w0_im), hypot(w.w1_re, w.w1_im));

		assert(fabs(u_nrm - 1.0) < 1e-5);
		assert(fabs(w_nrm - 1.0) < 1e-5);
		/* Verify w_perp == [-conj(u_I1), conj(u_I0)]. */
		assert(fabs((double)w.w0_re - (-(double)w.u1_re)) < 1e-6);
		assert(fabs((double)w.w0_im - (+(double)w.u1_im)) < 1e-6);
		assert(fabs((double)w.w1_re - (+(double)w.u0_re)) < 1e-6);
		assert(fabs((double)w.w1_im - (-(double)w.u0_im)) < 1e-6);
		/* Verify w_perp^H * u_I == 0 and w_perp^H * h_I == 0. */
		double c0r = w.w0_re, c0i = -w.w0_im;
		double c1r = w.w1_re, c1i = -w.w1_im;
		double orth_r = c0r * w.u0_re - c0i * w.u0_im + c1r * w.u1_re - c1i * w.u1_im;
		double orth_i = c0r * w.u0_im + c0i * w.u0_re + c1r * w.u1_im + c1i * w.u1_re;

		assert(hypot(orth_r, orth_i) < 1e-5);
		double null_r = c0r * h0r - c0i * h0i + c1r * h1r - c1i * h1i;
		double null_i = c0r * h0i + c0i * h0r + c1r * h1i + c1i * h1r;

		assert(hypot(null_r, null_i) < 1e-5);
	}

	/* Pre-burst directional interference covariance overrides target-mixed burst covariance. */
	{
		double phi = 1.1;
		struct esb_cov2 pre = {
			.r00 = 100.0, .r11 = 100.0,
			.r01_re = 99.0 * cos(-phi), .r01_im = 99.0 * sin(-phi),
			.samples = 100,
		};
		/* Target mixed with interferer at different angle -> burst cov is shifted. */
		struct esb_cov2 burst = {
			.r00 = 160.0, .r11 = 140.0,
			.r01_re = 99.0 * cos(-phi) - 35.0, .r01_im = 99.0 * sin(-phi) + 20.0,
			.samples = 100,
		};
		struct esb_irc_weights w;

		esb_irc_solve(&burst, &pre, &w);
		assert(w.valid == 1);
		double c0r = w.w0_re, c0i = -w.w0_im, c1r = w.w1_re, c1i = -w.w1_im;
		double nr = c0r * 1.0 + c1r * cos(phi) - c1i * sin(phi);
		double ni = c0i * 1.0 + c1r * sin(phi) + c1i * cos(phi);

		assert(hypot(nr, ni) < 1e-4);
	}

	/* Degenerate zero & isotropic covariances return finite regularized fallback with valid=0. */
	{
		struct esb_cov2 z = { 0, 0, 0, 0, 0 };
		struct esb_cov2 iso = { 50.0, 50.0, 0.0, 0.0, 100 };
		struct esb_irc_weights wz, wi;

		esb_irc_solve(&z, NULL, &wz);
		esb_irc_solve(&iso, NULL, &wi);
		assert(wz.valid == 0 && wi.valid == 0);
		assert(isfinite(wz.w0_re) && isfinite(wz.w1_re));
		assert(isfinite(wi.w0_re) && isfinite(wi.w1_re));
		assert(fabs(hypot(hypot(wi.w0_re, wi.w0_im), hypot(wi.w1_re, wi.w1_im)) - 1.0) < 1e-5);
	}
	printf("  esb_irc_solve invariants + pre_cov + regularized fallback: PASS\n");
}

/* ---- Test 3 & 4: Dual-RX +20 dB co-channel / +1 MHz IRC recovery & +2 MHz fir20 rejection ----- */

static void run_dual_rx_interferer_case(const char *label, double fs, int int_ch_off,
					float sir_db, int expect_mrc_zero, int use_irc)
{
	const double lo_hz = ESB_DEFAULT_LO_HZ;
	const int ch = 40;
	const int n_pkts = 10;
	const double pkt_dur_s = 0.00025;	/* 250 us window per packet */
	const int slices_per_pkt = (int)ceil((pkt_dur_s * fs) / (double)(ESB_SLICE_SAMPLES / 2)) + 4;
	const uint8_t addr[5] = { 0xE7, 0xA5, 0x3C, 0x91, 0x42 };

	struct synth_ring r;

	synth_ring_init(&r, slices_per_pkt, 1);
	struct esb_ddc *ddc = esb_ddc_new(&r.view, fs, lo_hz);

	assert(ddc != NULL);
	cf *p0 = malloc((size_t)r.n_time * sizeof(cf));
	cf *p1 = malloc((size_t)r.n_time * sizeof(cf));
	cf *out_mrc = malloc(8192 * sizeof(cf));
	cf *out_irc = malloc(8192 * sizeof(cf));

	assert(p0 && p1 && out_mrc && out_irc);

	/* Spatially distinct steering vectors separated by 60 deg. */
	const double phi_I = 0.55;
	const cf hI0 = 0.70710678f + 0.0f * I;
	const cf hI1 = 0.70710678f * ((float)cos(phi_I) + I * (float)sin(phi_I));
	const cf hO0 = -conjf(hI1);
	const cf hO1 = conjf(hI0);
	const float c60 = 0.5f, s60 = 0.8660254f;
	const cf hS0 = c60 * hI0 + s60 * hO0;
	const cf hS1 = c60 * hI1 + s60 * hO1;

	const float amp_S = 0.025f;
	const float amp_I = amp_S * powf(10.0f, sir_db / 20.0f);
	const float noise_std = 0.003f;
	const double f_sig = esb_channel_hz(ch) - lo_hz;
	const double f_int = esb_channel_hz(ch + int_ch_off) - lo_hz;

	int mrc_ok = 0, irc_ok = 0, fp_cnt = 0;

	for (int pi = 0; pi < n_pkts; pi++) {
		uint8_t payload[16];

		for (int k = 0; k < 16; k++)
			payload[k] = (uint8_t)(0x40u + pi * 11u + k * 3u);
		uint8_t fbits[320];
		int nbits = build_esb_frame(fbits, addr, 5, payload, 16, pi & 3, 1);
		int sig_len = 0;
		cf *sig_bb = synth_gfsk(fbits, nbits, fs, 2000000, 320000.0, &sig_len);

		/* Random interferer: wideband 2M GFSK for co-channel / +1 MHz, narrowband CW for +2 MHz
		 * (purely isolating 64-tap fir20 +-2 MHz stopband rejection without 2M FSK skirt overlap). */
		uint8_t ibits[512];

		for (int k = 0; k < 512; k++)
			ibits[k] = (uint8_t)(rng_u32() & 1u);
		int int_len = 0;
		cf *int_bb = (abs(int_ch_off) >= 2) ? NULL
						    : synth_gfsk(ibits, 512, fs, 2000000, 320000.0, &int_len);

		int lead = r.n_time / 5;

		assert(lead + sig_len + 200 < r.n_time);
		for (int i = 0; i < r.n_time; i++) {
			float n0r, n0i, n1r, n1i;

			rand_gauss2(&n0r, &n0i);
			rand_gauss2(&n1r, &n1i);
			cf s_rf = 0.0f;

			if (i >= lead && i < lead + sig_len) {
				double ph = 2.0 * M_PI * (f_sig / fs) * (double)i;

				s_rf = amp_S * sig_bb[i - lead] * ((float)cos(ph) + I * (float)sin(ph));
			}
			cf i_rf = 0.0f;

			if (i >= lead / 2 && i < r.n_time - lead / 2) {
				double ph = 2.0 * M_PI * (f_int / fs) * (double)i;
				cf env = int_bb ? int_bb[(i - lead / 2) % int_len] : (1.0f + 0.0f * I);

				i_rf = amp_I * env * ((float)cos(ph) + I * (float)sin(ph));
			}
			p0[i] = hS0 * s_rf + hI0 * i_rf + noise_std * (n0r + I * n0i);
			p1[i] = hS1 * s_rf + hI1 * i_rf + noise_std * (n1r + I * n1i);
		}
		pack_dual_ring(&r, p0, p1);
		free(sig_bb);
		free(int_bb);

		int64_t f_start = lead - (int64_t)(0.000010 * fs);
		int64_t f_end = lead + sig_len + (int64_t)(0.000010 * fs);
		int n_mrc = esb_ddc_extract_dual(ddc, ch, f_start, f_end, ESB_DDC_MRC,
						 0, 0, 0, 0, out_mrc, 8192, NULL);
		struct pkt_collect col;

		demod_scan_iq(out_mrc, n_mrc, 4, &col);
		int found_mrc = 0;

		for (int k = 0; k < col.n; k++) {
			if (col.pkts[k].addr_len == 5 && memcmp(col.pkts[k].addr, addr, 5) == 0 &&
			    col.pkts[k].payload_len == 16 && memcmp(col.pkts[k].payload, payload, 16) == 0)
				found_mrc = 1;
			else
				fp_cnt++;
		}
		mrc_ok += found_mrc;

		if (use_irc) {
			struct esb_irc_info info;
			int n_irc = esb_ddc_extract_irc(ddc, ch, f_start, f_end,
							0, 0, 0, 0, out_irc, 8192, NULL, &info);

			assert(n_irc > 200);
			assert(info.applied == 1);
			demod_scan_iq(out_irc, n_irc, 4, &col);
			int found_irc = 0;

			for (int k = 0; k < col.n; k++) {
				if (col.pkts[k].addr_len == 5 && memcmp(col.pkts[k].addr, addr, 5) == 0 &&
				    col.pkts[k].payload_len == 16 && memcmp(col.pkts[k].payload, payload, 16) == 0)
					found_irc = 1;
				else
					fp_cnt++;
			}
			irc_ok += found_irc;
		}
	}

	printf("  %-44s: MRC=%d/%d, IRC=%d/%d, FP=%d\n", label, mrc_ok, n_pkts, irc_ok, n_pkts, fp_cnt);
	assert(fp_cnt == 0);
	if (expect_mrc_zero)
		assert(mrc_ok == 0);
	if (use_irc)
		assert(irc_ok == n_pkts);
	else
		assert(mrc_ok == n_pkts);

	free(out_irc);
	free(out_mrc);
	free(p1);
	free(p0);
	esb_ddc_free(ddc);
	synth_ring_free(&r);
}

/* ---- Test 5: Pure interferer (no target) -> low residual, zero false positives ---------------- */

static void test_pure_interferer_no_false_positives(void)
{
	const double fs = ESB_DEFAULT_FS, lo_hz = ESB_DEFAULT_LO_HZ;
	const int ch = 40;
	struct synth_ring r;

	synth_ring_init(&r, 48, 1);
	struct esb_ddc *ddc = esb_ddc_new(&r.view, fs, lo_hz);

	assert(ddc != NULL);
	cf *p0 = malloc((size_t)r.n_time * sizeof(cf));
	cf *p1 = malloc((size_t)r.n_time * sizeof(cf));
	cf *out = malloc(8192 * sizeof(cf));

	assert(p0 && p1 && out);
	const double f_ch = esb_channel_hz(ch) - lo_hz;
	const float noise_std = 0.004f;
	const cf hI0 = 0.70710678f, hI1 = 0.70710678f * ((float)cos(1.2) + I * (float)sin(1.2));

	for (int i = 0; i < r.n_time; i++) {
		float n0r, n0i, n1r, n1i;

		rand_gauss2(&n0r, &n0i);
		rand_gauss2(&n1r, &n1i);
		double ph = 2.0 * M_PI * ((f_ch + 120000.0) / fs) * (double)i;
		cf tone = 0.25f * ((float)cos(ph) + I * (float)sin(ph));

		p0[i] = hI0 * tone + noise_std * (n0r + I * n0i);
		p1[i] = hI1 * tone + noise_std * (n1r + I * n1i);
	}
	pack_dual_ring(&r, p0, p1);
	struct esb_irc_info info;
	int n = esb_ddc_extract_irc(ddc, ch, 2000, r.n_time - 2000, 0, 0, 0, 0, out, 8192, NULL, &info);

	assert(n > 400);
	assert(info.applied == 1);
	double null_ratio_db = 10.0 * log10((info.lam_max + 1e-12) / (info.lam_min + 1e-12));

	printf("  pure +35 dB interferer IRC null depth: %.1f dB (lam_min=%.1f, peak_res=%.1f)\n",
	       null_ratio_db, info.lam_min, (double)info.peak_res_pwr);
	assert(null_ratio_db >= 35.0);
	struct pkt_collect col;

	assert(demod_scan_iq(out, n, 4, &col) == 0);

	free(out);
	free(p1);
	free(p0);
	esb_ddc_free(ddc);
	synth_ring_free(&r);
}

/* ---- Test 6: Clean single-RX & dual-RX zero-regression ---------------------------------------- */

static void test_clean_single_and_dual_rx_regression(void)
{
	const double fs = ESB_DEFAULT_FS, lo_hz = ESB_DEFAULT_LO_HZ;
	const uint8_t addr[5] = { 0xC2, 0xD3, 0xE4, 0xF5, 0x06 };
	const uint8_t payload[12] = "clean-esb-ok";
	const struct { int rate; double dev; int sps; int ch; } cfgs[] = {
		{ 2000000, 320000.0,  4, 25 },
		{ 1000000, 160000.0,  8, 60 },
		{  250000, 160000.0, 32, 95 },
	};

	for (size_t ci = 0; ci < sizeof(cfgs) / sizeof(cfgs[0]); ci++) {
		uint8_t fbits[320];
		int nbits = build_esb_frame(fbits, addr, 5, payload, 12, (int)ci, 1);
		int sig_len = 0;
		cf *sig = synth_gfsk(fbits, nbits, fs, cfgs[ci].rate, cfgs[ci].dev, &sig_len);
		double f_ch = esb_channel_hz(cfgs[ci].ch) - lo_hz;

		/* Single-RX */
		for (int dual = 0; dual <= 1; dual++) {
			int sl_samp = dual ? (ESB_SLICE_SAMPLES / 2) : ESB_SLICE_SAMPLES;
			int nslices = (sig_len + 8000) / sl_samp + 4;
			struct synth_ring r;

			synth_ring_init(&r, nslices, dual);
			struct esb_ddc *ddc = esb_ddc_new(&r.view, fs, lo_hz);
			cf *p0 = calloc((size_t)r.n_time, sizeof(cf));
			cf *p1 = dual ? calloc((size_t)r.n_time, sizeof(cf)) : NULL;
			cf *out = malloc(32768 * sizeof(cf));

			assert(ddc && p0 && (!dual || p1) && out);
			int lead = 4000;

			for (int i = 0; i < r.n_time; i++) {
				float n0r, n0i, n1r, n1i;

				rand_gauss2(&n0r, &n0i);
				rand_gauss2(&n1r, &n1i);
				cf s = 0.0f;

				if (i >= lead && i < lead + sig_len) {
					double ph = 2.0 * M_PI * (f_ch / fs) * (double)i;

					s = 0.12f * sig[i - lead] * ((float)cos(ph) + I * (float)sin(ph));
				}
				p0[i] = s + 0.004f * (n0r + I * n0i);
				if (dual)
					p1[i] = s * (0.6f + 0.8f * I) + 0.004f * (n1r + I * n1i);
			}
			if (dual)
				pack_dual_ring(&r, p0, p1);
			else
				pack_single_ring(&r, p0);
			int n = esb_ddc_extract_dual(ddc, cfgs[ci].ch, lead - 1200, lead + sig_len + 1200,
						     dual ? ESB_DDC_MRC : ESB_DDC_PATH0,
						     0, 0, 0, 0, out, 32768, NULL);
			struct pkt_collect col;

			assert(demod_scan_iq(out, n, cfgs[ci].sps, &col) >= 1);
			assert(col.pkts[0].addr_len == 5 && memcmp(col.pkts[0].addr, addr, 5) == 0);
			assert(col.pkts[0].payload_len == 12 && memcmp(col.pkts[0].payload, payload, 12) == 0);

			free(out);
			free(p1);
			free(p0);
			esb_ddc_free(ddc);
			synth_ring_free(&r);
		}
		free(sig);
	}
	printf("  clean single-RX & dual-RX (2M/1M/250k) regression: PASS\n");
}

int main(void)
{
	printf("esb_irc_check:\n");
	test_fir20_64tap_response();
	test_irc_solve_invariants();
	run_dual_rx_interferer_case("160M dual-RX co-ch +20 dB interferer", ESB_DEFAULT_FS, 0, 20.0f, 1, 1);
	run_dual_rx_interferer_case("160M dual-RX adj +1 MHz +20 dB interferer", ESB_DEFAULT_FS, 1, 20.0f, 1, 1);
	run_dual_rx_interferer_case("160M dual-RX adj +2 MHz +30 dB (fir20 64t)", ESB_DEFAULT_FS, 2, 30.0f, 0, 0);
	run_dual_rx_interferer_case("80M  dual-RX co-ch +20 dB interferer", 80000000.0, 0, 20.0f, 1, 1);
	test_pure_interferer_no_false_positives();
	test_clean_single_and_dual_rx_regression();
	printf("ALL PASS\n");
	return 0;
}
