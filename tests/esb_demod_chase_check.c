// SPDX-License-Identifier: MIT
/* C11 ASAN+UBSAN unit tests for T0-05:
 *   1. CRC-16/CCITT syndrome table (syn16) linearity across all 1-bit & 2-bit positions.
 *   2. Rate-matched 1M/250k pre-discriminator Kaiser LPF + full-symbol Gaussian MF gain
 *      (with +-250 kHz CFO), 2M zero-regression, and click-aware soft LLR ranking.
 *   3. Known-address Chase-1 & Chase-2 recovery (ESB_ENHANCED 5B/4B, ESB_EXT9, ESB_LEGACY,
 *      5B address 1-bit flip, PCF length-bit flip, sibling-pipe disambiguation).
 *   4. Strict rejection of unknown addresses, unconfirmed tracker devices, and pure random
 *      noise (zero false devices guaranteed).
 *   5. Preamble-damaged Packet 0 rescue (0-flip and combined preamble + Chase-1) without
 *      duplicating spans already decoded by esb_scan(). */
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

static uint32_t rng_state = 0x51a7c0deu;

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

static void push_byte_msb(uint8_t *dst, int *pos, uint8_t b)
{
	for (int k = 7; k >= 0; k--)
		dst[(*pos)++] = (uint8_t)((b >> k) & 1u);
}

static int build_esb_frame(uint8_t *bits, const uint8_t *addr, int addr_len,
			   const uint8_t *payload, int plen, int pid, int no_ack,
			   enum esb_kind kind, uint8_t preamble_xor)
{
	int n = 0;
	uint8_t pre = (addr[0] & 0x80u) ? 0xAAu : 0x55u;

	push_byte_msb(bits, &n, (uint8_t)(pre ^ preamble_xor));
	int body_start = n;

	for (int i = 0; i < addr_len; i++)
		push_byte_msb(bits, &n, addr[i]);
	if (kind == ESB_ENHANCED) {
		for (int k = 5; k >= 0; k--)
			bits[n++] = (uint8_t)((plen >> k) & 1);
		bits[n++] = (uint8_t)((pid >> 1) & 1);
		bits[n++] = (uint8_t)(pid & 1);
		bits[n++] = (uint8_t)(no_ack & 1);
		for (int i = 0; i < plen; i++)
			push_byte_msb(bits, &n, payload[i]);
	} else if (kind == ESB_EXT9) {
		assert(plen == ESB_PAYLOAD_MAX);
		bits[n++] = 1u;
		for (int i = 0; i < ESB_PAYLOAD_MAX; i++)
			push_byte_msb(bits, &n, payload[i]);
	} else {
		for (int i = 0; i < plen; i++)
			push_byte_msb(bits, &n, payload[i]);
	}
	uint16_t crc = esb_crc16(bits + body_start, n - body_start);

	push_byte_msb(bits, &n, (uint8_t)(crc >> 8));
	push_byte_msb(bits, &n, (uint8_t)(crc & 0xffu));
	return n;
}

struct pkt_collect {
	struct esb_packet pkts[8];
	int n;
};

static void collect_cb(void *ctx, const struct esb_packet *p)
{
	struct pkt_collect *c = ctx;

	if (c->n < 8)
		c->pkts[c->n++] = *p;
}

/* Synthesize BT=0.5 GFSK baseband IQ at 8.0 Msps with CFO and 4.5 MHz bandlimited AWGN. */
static int synth_gfsk_8m(const uint8_t *bits, int nbits, int sps, double dev_hz,
			 double cfo_hz, float snr_wb_db, cf *out, int max_out)
{
	const double fs = ESB_CHAN_FS_HZ;
	const int lead = 64 * sps;
	const int tail = 64 * sps;
	const int sig_n = nbits * sps;
	const int total = lead + sig_n + tail;

	assert(total <= max_out);

	float *sym = calloc((size_t)sig_n, sizeof(float));
	float *finst = calloc((size_t)sig_n, sizeof(float));
	assert(sym && finst);

	for (int b = 0; b < nbits; b++) {
		float v = bits[b] ? 1.0f : -1.0f;

		for (int k = 0; k < sps; k++)
			sym[b * sps + k] = v;
	}

	/* BT=0.5 Gaussian pulse shaping filter. */
	int ghalf = sps;
	float g[65];
	float gsum = 0.0f;
	float sigma = (float)sps * 0.265f;

	assert(2 * ghalf + 1 <= 65);
	for (int k = -ghalf; k <= ghalf; k++) {
		float w = expf(-0.5f * ((float)k / sigma) * ((float)k / sigma));

		g[k + ghalf] = w;
		gsum += w;
	}
	for (int k = 0; k <= 2 * ghalf; k++)
		g[k] /= gsum;
	for (int i = 0; i < sig_n; i++) {
		float acc = 0.0f;

		for (int k = -ghalf; k <= ghalf; k++) {
			int idx = i + k;

			if (idx < 0)
				idx = 0;
			else if (idx >= sig_n)
				idx = sig_n - 1;
			acc += g[k + ghalf] * sym[idx];
		}
		finst[i] = acc * (float)dev_hz;
	}

	/* 4.5 MHz bandlimited AWGN matching DDC fir20 channel bandwidth. */
	enum { WBH = 12, WBN = 25 };
	float hwb[WBN];
	float hwb_e = 0.0f;

	for (int k = -WBH; k <= WBH; k++) {
		double x = 2.0 * (2.25e6 / fs) * (double)k;
		double sinc = (k == 0) ? 1.0 : (sin(M_PI * x) / (M_PI * x));
		double win = 0.54 + 0.46 * cos(M_PI * (double)k / (double)WBH);
		float v = (float)(sinc * win);

		hwb[k + WBH] = v;
		hwb_e += v * v;
	}
	float inv_e = 1.0f / sqrtf(hwb_e);

	for (int k = 0; k < WBN; k++)
		hwb[k] *= inv_e;

	float *wr = calloc((size_t)(total + WBN), sizeof(float));
	float *wi = calloc((size_t)(total + WBN), sizeof(float));
	assert(wr && wi);
	for (int i = 0; i < total + WBN; i++)
		rand_gauss2(&wr[i], &wi[i]);

	float n_scale = powf(10.0f, -snr_wb_db / 20.0f) * 0.70710678f;
	double ph = 0.0;

	for (int i = 0; i < total; i++) {
		float nr = 0.0f, ni = 0.0f;

		for (int k = 0; k < WBN; k++) {
			nr += hwb[k] * wr[i + k];
			ni += hwb[k] * wi[i + k];
		}
		float sr = 0.0f, si = 0.0f;

		if (i >= lead && i < lead + sig_n) {
			ph += 2.0 * M_PI * ((double)finst[i - lead] + cfo_hz) / fs;
			sr = (float)cos(ph);
			si = (float)sin(ph);
		}
		out[i] = (sr + n_scale * nr) + (si + n_scale * ni) * I;
	}

	free(sym);
	free(finst);
	free(wr);
	free(wi);
	return total;
}

static void test_crc16_syndrome_linearity(void)
{
	uint8_t addr[5] = { 0xE7, 0xD3, 0xA1, 0x5B, 0x42 };
	uint8_t payload[32];

	for (int i = 0; i < 32; i++)
		payload[i] = (uint8_t)(0x31u + i * 7u);

	uint8_t frame[400];
	int nbits = build_esb_frame(frame, addr, 5, payload, 32, 2, 1, ESB_ENHANCED, 0);
	int body = 40 + 9 + 32 * 8;
	int total = body + 16;

	assert(nbits == 8 + total);
	uint8_t *f = frame + 8;

	/* Exhaustive 1-bit flip check across every bit of the 321-bit frame. */
	for (int pos = 0; pos < total; pos++) {
		f[pos] ^= 1u;
		uint16_t got = 0;

		for (int k = 0; k < 16; k++)
			got = (uint16_t)((got << 1) | (f[body + k] & 1u));
		uint16_t syn = (uint16_t)(esb_crc16(f, body) ^ got);
		uint16_t exp = esb_crc16_syndrome(total - 1 - pos);

		assert(syn != 0);
		assert(syn == exp);
		f[pos] ^= 1u;
	}

	/* 2-bit linearity check across 200 pairs. */
	for (int t = 0; t < 200; t++) {
		int p0 = (int)(rng_u32() % (uint32_t)total);
		int p1 = (int)(rng_u32() % (uint32_t)total);

		if (p0 == p1)
			p1 = (p1 + 1) % total;
		f[p0] ^= 1u;
		f[p1] ^= 1u;
		uint16_t got = 0;

		for (int k = 0; k < 16; k++)
			got = (uint16_t)((got << 1) | (f[body + k] & 1u));
		uint16_t syn = (uint16_t)(esb_crc16(f, body) ^ got);
		uint16_t exp = (uint16_t)(esb_crc16_syndrome(total - 1 - p0) ^
					  esb_crc16_syndrome(total - 1 - p1));

		assert(syn == exp);
		f[p0] ^= 1u;
		f[p1] ^= 1u;
	}
	printf("  [PASS] crc16 syndrome linearity (all %d single-bit + 200 pairs)\n", total);
}

static void test_prefilter_and_gaussian_mf_gain(void)
{
	const uint8_t addr[5] = { 0xC2, 0x89, 0x34, 0x71, 0xA5 };
	const uint8_t payload[12] = { 0x10, 0x21, 0x32, 0x43, 0x54, 0x65,
				      0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB };
	uint8_t fbits[320];
	int f_n = build_esb_frame(fbits, addr, 5, payload, 12, 1, 0, ESB_ENHANCED, 0);
	struct esb_scan_cfg scfg;

	esb_scan_cfg_default(&scfg);

	enum { MAX_IQ = 20000 };
	cf *iq = malloc(MAX_IQ * sizeof(cf));
	cf *iq_f = malloc(MAX_IQ * sizeof(cf));
	float *freq = malloc(MAX_IQ * sizeof(float));
	float *pwr = malloc(MAX_IQ * sizeof(float));
	uint8_t *dbits = malloc(4096);
	float *llr = malloc(4096 * sizeof(float));
	assert(iq && iq_f && freq && pwr && dbits && llr);

	/* 1. 1 Mbps @ +250 kHz CFO, weak wideband SNR = +11 dB (in 4.5 MHz channel). */
	int ok_1m_raw = 0, ok_1m_lpf = 0;
	const int trials = 20;

	for (int t = 0; t < trials; t++) {
		int ns = synth_gfsk_8m(fbits, f_n, 8, 160000.0, 250000.0, 11.0f, iq, MAX_IQ);
		double mw = 0.0;
		float mp = 0.0f, pthr = 0.0f;
		int af = 0, al = 0;
		int nf = esb_demod_prep(iq, ns, freq, pwr, &mw, &mp, &pthr, &af, &al);
		int nb = esb_demod_slice_soft(freq, pwr, nf, af, al, 8, mw, pthr, dbits, llr, 4096, NULL);
		struct pkt_collect c0 = { 0 };

		esb_scan(dbits, nb, &scfg, collect_cb, &c0);
		if (c0.n > 0)
			ok_1m_raw++;

		assert(esb_demod_prefilter(iq, ns, mw, 8, iq_f) == ns);
		double fmw = 0.0;
		float fmp = 0.0f, fpthr = 0.0f;
		int faf = 0, fal = 0;
		int fnf = esb_demod_prep(iq_f, ns, freq, pwr, &fmw, &fmp, &fpthr, &faf, &fal);
		int fnb = esb_demod_slice_soft(freq, pwr, fnf, faf, fal, 8, fmw, fpthr, dbits, llr, 4096, NULL);
		struct pkt_collect c1 = { 0 };

		esb_scan(dbits, fnb, &scfg, collect_cb, &c1);
		if (c1.n > 0 && memcmp(c1.pkts[0].payload, payload, sizeof(payload)) == 0)
			ok_1m_lpf++;
	}
	assert(ok_1m_lpf >= 16);
	assert(ok_1m_lpf > ok_1m_raw + 8);

	/* 2. 250 kbps @ -250 kHz CFO, weak wideband SNR = +5 dB (in 4.5 MHz channel). */
	int ok_250k_raw = 0, ok_250k_lpf = 0;

	for (int t = 0; t < trials; t++) {
		int ns = synth_gfsk_8m(fbits, f_n, 32, 160000.0, -250000.0, 5.0f, iq, MAX_IQ);
		double mw = 0.0;
		float mp = 0.0f, pthr = 0.0f;
		int af = 0, al = 0;
		int nf = esb_demod_prep(iq, ns, freq, pwr, &mw, &mp, &pthr, &af, &al);
		int nb = esb_demod_slice_soft(freq, pwr, nf, af, al, 32, mw, pthr, dbits, llr, 4096, NULL);
		struct pkt_collect c0 = { 0 };

		esb_scan(dbits, nb, &scfg, collect_cb, &c0);
		if (c0.n > 0)
			ok_250k_raw++;

		assert(esb_demod_prefilter(iq, ns, mw, 32, iq_f) == ns);
		double fmw = 0.0;
		float fmp = 0.0f, fpthr = 0.0f;
		int faf = 0, fal = 0;
		int fnf = esb_demod_prep(iq_f, ns, freq, pwr, &fmw, &fmp, &fpthr, &faf, &fal);
		int fnb = esb_demod_slice_soft(freq, pwr, fnf, faf, fal, 32, fmw, fpthr, dbits, llr, 4096, NULL);
		struct pkt_collect c1 = { 0 };

		esb_scan(dbits, fnb, &scfg, collect_cb, &c1);
		if (c1.n > 0 && memcmp(c1.pkts[0].payload, payload, sizeof(payload)) == 0)
			ok_250k_lpf++;
	}
	assert(ok_250k_lpf >= 18);
	assert(ok_250k_lpf > ok_250k_raw + 10);

	/* 3. 2 Mbps zero regression + click-aware soft LLR verification. */
	int ns2 = synth_gfsk_8m(fbits, f_n, 4, 320000.0, 180000.0, 18.0f, iq, MAX_IQ);
	double mw2 = 0.0;
	float mp2 = 0.0f, pthr2 = 0.0f;
	int af2 = 0, al2 = 0;
	int nf2 = esb_demod_prep(iq, ns2, freq, pwr, &mw2, &mp2, &pthr2, &af2, &al2);
	int nb2 = esb_demod_slice_soft(freq, pwr, nf2, af2, al2, 4, mw2, pthr2, dbits, llr, 4096, NULL);
	struct pkt_collect c2 = { 0 };

	esb_scan(dbits, nb2, &scfg, collect_cb, &c2);
	assert(c2.n == 1 && memcmp(c2.pkts[0].payload, payload, sizeof(payload)) == 0);

	/* Inject a synthetic FM click (deep envelope fade + huge +-2.8 rad spike) at one symbol
	 * and verify click-aware LLR assigns it MUCH lower |llr| than clean surrounding bits! */
	int s0 = 0;
	int nb_clean = esb_demod_slice_soft(freq, pwr, nf2, af2, al2, 4, mw2, pthr2, dbits, llr, 4096, &s0);

	assert(nb_clean > c2.pkts[0].bit_offset + 60);
	int target_bit = c2.pkts[0].bit_offset + 52;
	int click_s = s0 + target_bit * 4;

	for (int k = -2; k < 6; k++) {
		freq[click_s + k] = (float)mw2 + 2.8f;
		pwr[click_s + k] = 1e-5f * mp2;
	}
	int nb_clk = esb_demod_slice_soft(freq, pwr, nf2, af2, al2, 4, mw2, pthr2, dbits, llr, 4096, NULL);

	assert(nb_clk == nb_clean);
	float click_mag = fabsf(llr[target_bit]);
	float clean_mag = fabsf(llr[target_bit + 4]);

	assert(click_mag < 0.05f * clean_mag);

	free(iq);
	free(iq_f);
	free(freq);
	free(pwr);
	free(dbits);
	free(llr);
	printf("  [PASS] pre-LPF + Gaussian MF gain (1M=%d/%d vs raw %d/%d; 250k=%d/%d vs raw %d/%d; 2M click-LLR ok)\n",
	       ok_1m_lpf, trials, ok_1m_raw, trials, ok_250k_lpf, trials, ok_250k_raw, trials);
}

static void init_strong_llrs(const uint8_t *bits, float *llr, int n)
{
	for (int i = 0; i < n; i++)
		llr[i] = bits[i] ? 5.0f : -5.0f;
}

static void flip_weak(uint8_t *bits, float *llr, int idx, float mag)
{
	bits[idx] ^= 1u;
	llr[idx] = bits[idx] ? mag : -mag;
}

static void test_chase1_chase2_known_addresses(void)
{
	struct esb_scan_cfg scfg;

	esb_scan_cfg_default(&scfg);
	scfg.try_legacy = 1;

	/* 1. ESB_ENHANCED 5B: Chase-1 in payload, CRC, PCF PID, PCF length, and 5B address;
	 *    Chase-2 in payload+payload, addr+payload, and PCF-len+payload. */
	const uint8_t addr5[5] = { 0x56, 0x95, 0xA9, 0xA9, 0xCC };
	const uint8_t pay8[8] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44 };
	struct esb_known_addr ka5 = {
		.addr = { 0x56, 0x95, 0xA9, 0xA9, 0xCC },
		.addr_len = 5,
		.kind = ESB_ENHANCED,
		.payload_len = 8,
	};
	uint8_t orig[400], work[400];
	float llr[400];
	struct pkt_collect res;
	int nbits = build_esb_frame(orig, addr5, 5, pay8, 8, 2, 1, ESB_ENHANCED, 0);
	/* Frame offset inside orig is 8 (after 1-byte preamble). */
	const int cases_1bit[] = {
		8 + 40 + 9 + 17,	/* payload bit */
		8 + 40 + 9 + 64 + 11,	/* CRC bit */
		8 + 40 + 7,		/* PCF PID bit */
		8 + 40 + 0,		/* PCF length MSB (turns 8 -> 40 > 32!) */
		8 + 19,			/* 5B address bit */
	};

	for (size_t c = 0; c < sizeof(cases_1bit) / sizeof(cases_1bit[0]); c++) {
		memcpy(work, orig, (size_t)nbits);
		init_strong_llrs(work, llr, nbits);
		flip_weak(work, llr, cases_1bit[c], 0.05f);

		memset(&res, 0, sizeof(res));
		assert(esb_scan(work, nbits, &scfg, collect_cb, &res) == 0);
		memset(&res, 0, sizeof(res));
		assert(esb_scan_known_chase(work, llr, nbits, &scfg, &ka5, 1, NULL, 0, 2, collect_cb, &res) == 1);
		assert(res.n == 1);
		assert(res.pkts[0].repaired == 1);
		assert(res.pkts[0].preamble_rescued == 0);
		assert(res.pkts[0].payload_len == 8);
		assert(memcmp(res.pkts[0].addr, addr5, 5) == 0);
		assert(memcmp(res.pkts[0].payload, pay8, 8) == 0);
	}

	const int cases_2bit[][2] = {
		{ 8 + 40 + 9 + 5, 8 + 40 + 9 + 51 },		/* 2 payload bits */
		{ 8 + 40 + 9 + 30, 8 + 40 + 9 + 64 + 3 },	/* payload + CRC */
		{ 8 + 12, 8 + 40 + 9 + 44 },			/* 5B address + payload */
		{ 8 + 40 + 1, 8 + 40 + 9 + 20 },		/* PCF length + payload */
	};

	for (size_t c = 0; c < sizeof(cases_2bit) / sizeof(cases_2bit[0]); c++) {
		memcpy(work, orig, (size_t)nbits);
		init_strong_llrs(work, llr, nbits);
		flip_weak(work, llr, cases_2bit[c][0], 0.04f);
		flip_weak(work, llr, cases_2bit[c][1], 0.06f);

		memset(&res, 0, sizeof(res));
		assert(esb_scan_known_chase(work, llr, nbits, &scfg, &ka5, 1, NULL, 0, 2, collect_cb, &res) == 1);
		assert(res.n == 1 && res.pkts[0].repaired == 2);
		assert(memcmp(res.pkts[0].addr, addr5, 5) == 0);
		assert(memcmp(res.pkts[0].payload, pay8, 8) == 0);
	}

	/* 2. ESB_ENHANCED 4B address: exact addr + 2-bit payload repair. */
	const uint8_t addr4[4] = { 0x3A, 0x7C, 0x19, 0xE2 };
	struct esb_known_addr ka4 = {
		.addr = { 0x3A, 0x7C, 0x19, 0xE2 },
		.addr_len = 4,
		.kind = ESB_ENHANCED,
		.payload_len = 8,
	};
	int nb4 = build_esb_frame(orig, addr4, 4, pay8, 8, 1, 0, ESB_ENHANCED, 0);

	memcpy(work, orig, (size_t)nb4);
	init_strong_llrs(work, llr, nb4);
	flip_weak(work, llr, 8 + 32 + 9 + 10, 0.03f);
	flip_weak(work, llr, 8 + 32 + 9 + 41, 0.04f);
	memset(&res, 0, sizeof(res));

	assert(esb_scan_known_chase(work, llr, nb4, &scfg, &ka4, 1, NULL, 0, 2, collect_cb, &res) == 1);
	assert(res.pkts[0].repaired == 2 && memcmp(res.pkts[0].payload, pay8, 8) == 0);

	/* 3. ESB_EXT9 (257-bit video): MSB=1 flag bit flip + payload bit flip (Chase-2). */
	uint8_t pay32[32];

	for (int i = 0; i < 32; i++)
		pay32[i] = (uint8_t)(0xA0u + i);
	struct esb_known_addr ka_ext9 = {
		.addr = { 0x56, 0x95, 0xA9, 0xA9, 0xCC },
		.addr_len = 5,
		.kind = ESB_EXT9,
		.payload_len = 32,
	};
	int nb_ext = build_esb_frame(orig, addr5, 5, pay32, 32, 0, 0, ESB_EXT9, 0);

	memcpy(work, orig, (size_t)nb_ext);
	init_strong_llrs(work, llr, nb_ext);
	flip_weak(work, llr, 8 + 40, 0.03f);		/* flip MSB=1 flag bit */
	flip_weak(work, llr, 8 + 41 + 100, 0.04f);	/* flip payload bit */
	memset(&res, 0, sizeof(res));

	assert(esb_scan_known_chase(work, llr, nb_ext, &scfg, &ka_ext9, 1, NULL, 0, 2, collect_cb, &res) == 1);
	assert(res.pkts[0].kind == ESB_EXT9 && res.pkts[0].repaired == 2);
	assert(memcmp(res.pkts[0].payload, pay32, 32) == 0);

	/* 4. ESB_LEGACY (no PCF): Chase-1 repair. */
	struct esb_known_addr ka_leg = {
		.addr = { 0x56, 0x95, 0xA9, 0xA9, 0xCC },
		.addr_len = 5,
		.kind = ESB_LEGACY,
		.payload_len = 8,
	};
	int nb_leg = build_esb_frame(orig, addr5, 5, pay8, 8, 0, 0, ESB_LEGACY, 0);

	memcpy(work, orig, (size_t)nb_leg);
	init_strong_llrs(work, llr, nb_leg);
	flip_weak(work, llr, 8 + 40 + 23, 0.02f);
	memset(&res, 0, sizeof(res));

	assert(esb_scan_known_chase(work, llr, nb_leg, &scfg, &ka_leg, 1, NULL, 0, 2, collect_cb, &res) == 1);
	assert(res.pkts[0].kind == ESB_LEGACY && res.pkts[0].repaired == 1);
	assert(memcmp(res.pkts[0].payload, pay8, 8) == 0);

	/* 5. Sibling pipes (...cc and ...cd): preamble-damaged ...cd packet must decode as ...cd! */
	const uint8_t addr_cd[5] = { 0x56, 0x95, 0xA9, 0xA9, 0xCD };
	struct esb_known_addr siblings[2] = {
		ka5,
		{ .addr = { 0x56, 0x95, 0xA9, 0xA9, 0xCD }, .addr_len = 5, .kind = ESB_ENHANCED, .payload_len = 8 },
	};
	int nb_sib = build_esb_frame(orig, addr_cd, 5, pay8, 8, 3, 0, ESB_ENHANCED, 0xFFu);

	init_strong_llrs(orig, llr, nb_sib);
	memset(&res, 0, sizeof(res));

	assert(esb_scan_known_chase(orig, llr, nb_sib, &scfg, siblings, 2, NULL, 0, 2, collect_cb, &res) == 1);
	assert(res.pkts[0].repaired == 0 && res.pkts[0].preamble_rescued == 1);
	assert(memcmp(res.pkts[0].addr, addr_cd, 5) == 0);

	printf("  [PASS] Chase-1/2 recovery (ESB_ENHANCED 5B/4B, ESB_EXT9, ESB_LEGACY, sibling pipes)\n");
}

static void test_chase_unknown_and_noise_zero_false_devices(void)
{
	struct esb_scan_cfg scfg;

	esb_scan_cfg_default(&scfg);
	scfg.try_legacy = 1;

	/* Unknown address with 1-bit error MUST NOT be recovered by Chase. */
	struct esb_known_addr known[4] = {
		{ .addr = { 0x56, 0x95, 0xA9, 0xA9, 0xCC }, .addr_len = 5, .kind = ESB_ENHANCED, .payload_len = 8 },
		{ .addr = { 0xE7, 0xD3, 0xA1, 0x5B, 0x42 }, .addr_len = 5, .kind = ESB_ENHANCED, .payload_len = 16 },
		{ .addr = { 0x3A, 0x7C, 0x19, 0xE2 },       .addr_len = 4, .kind = ESB_ENHANCED, .payload_len = 8 },
		{ .addr = { 0x56, 0x95, 0xA9, 0xA9, 0xCD }, .addr_len = 5, .kind = ESB_EXT9,     .payload_len = 32 },
	};
	const uint8_t unk_addr[5] = { 0x91, 0x82, 0x73, 0x64, 0x55 };
	const uint8_t pay8[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	uint8_t work[256];
	float llr[256];
	int nb = build_esb_frame(work, unk_addr, 5, pay8, 8, 0, 0, ESB_ENHANCED, 0);

	init_strong_llrs(work, llr, nb);
	flip_weak(work, llr, 8 + 40 + 9 + 12, 0.01f);
	struct pkt_collect ch = { 0 };

	assert(esb_scan_known_chase(work, llr, nb, &scfg, known, 4, NULL, 0, 2, collect_cb, &ch) == 0);
	assert(ch.n == 0);

	/* 50,000 random noise bits + random LLRs -> ZERO false detections! */
	enum { N_NOISE = 50000 };
	uint8_t *nbuf = malloc(N_NOISE);
	float *nllr = malloc(N_NOISE * sizeof(float));
	assert(nbuf && nllr);
	for (int i = 0; i < N_NOISE; i++) {
		nbuf[i] = (uint8_t)(rng_u32() & 1u);
		float mag = 0.01f + 2.0f * rand_uniform();

		nllr[i] = nbuf[i] ? mag : -mag;
	}
	assert(esb_scan_known_chase(nbuf, nllr, N_NOISE, &scfg, known, 4, NULL, 0, 2, collect_cb, &ch) == 0);
	assert(ch.n == 0);
	free(nbuf);
	free(nllr);

	/* Tracker confirmation gate: 1 hit (unconfirmed) must NOT enter known snapshot;
	 * 2nd hit (confirmed) MUST enter known snapshot with dominant payload_len! */
	struct esb_tracker *trk = esb_track_new(NULL);
	assert(trk);
	struct esb_packet p = {
		.addr = { 0xA4, 0xB5, 0xC6, 0xD7, 0xE8 },
		.addr_len = 5,
		.payload = { 1, 2, 3, 4, 5, 6 },
		.payload_len = 6,
		.crc_len = 2,
		.crc = 0x1234,
		.kind = ESB_ENHANCED,
	};
	struct esb_rx_meta m = { .t_ns = 1000000ull, .channel = 40, .rate_bps = 2000000 };
	struct esb_known_addr snap[ESB_KNOWN_MAX];

	assert(esb_track_add(trk, &p, &m) == 0);
	assert(esb_track_snapshot_known(trk, 2000000, snap, ESB_KNOWN_MAX) == 0);
	m.t_ns += 500000ull;
	assert(esb_track_add(trk, &p, &m) == 1);
	assert(esb_track_snapshot_known(trk, 1000000, snap, ESB_KNOWN_MAX) == 0);
	assert(esb_track_snapshot_known(trk, 2000000, snap, ESB_KNOWN_MAX) == 1);
	assert(memcmp(snap[0].addr, p.addr, 5) == 0 && snap[0].payload_len == 6);
	esb_track_free(trk);

	printf("  [PASS] strict rejection of unknown addresses, 50k noise bits, and unconfirmed devices\n");
}

static void test_preamble_damaged_packet0_rescue(void)
{
	struct esb_scan_cfg scfg;

	esb_scan_cfg_default(&scfg);
	const uint8_t addr[5] = { 0x7A, 0x4C, 0x91, 0xE3, 0x28 };
	const uint8_t pay0[10] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99 };
	const uint8_t pay1[10] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02, 0x03, 0x04 };
	struct esb_known_addr ka = {
		.addr = { 0x7A, 0x4C, 0x91, 0xE3, 0x28 },
		.addr_len = 5,
		.kind = ESB_ENHANCED,
		.payload_len = 10,
	};

	uint8_t burst[600];
	float llr[600];
	int pos = 0;

	/* Leading garbage bits, Packet 0 with 6 corrupted preamble bits (PA ramp-up),
	 * 12 idle bits, then Packet 1 with intact preamble. */
	for (int i = 0; i < 8; i++)
		burst[pos++] = 0u;
	int p0_start = pos;
	int n0 = build_esb_frame(burst + pos, addr, 5, pay0, 10, 0, 0, ESB_ENHANCED, 0xFCu);

	pos += n0;
	for (int i = 0; i < 12; i++)
		burst[pos++] = (uint8_t)(i & 1);
	int n1 = build_esb_frame(burst + pos, addr, 5, pay1, 10, 1, 0, ESB_ENHANCED, 0x00u);

	pos += n1;
	init_strong_llrs(burst, llr, pos);

	/* Normal esb_scan misses Packet 0 and decodes only Packet 1. */
	struct pkt_collect norm = { 0 };

	assert(esb_scan(burst, pos, &scfg, collect_cb, &norm) == 1);
	assert(memcmp(norm.pkts[0].payload, pay1, 10) == 0);

	/* Record Packet 1's span and run esb_scan_known_chase -> rescues ONLY Packet 0! */
	struct esb_bit_span skip = {
		.start = norm.pkts[0].bit_offset,
		.end = norm.pkts[0].bit_offset + (5 + 10 + 2) * 8 + 9,
	};
	struct pkt_collect resc = { 0 };

	assert(esb_scan_known_chase(burst, llr, pos, &scfg, &ka, 1, &skip, 1, 2, collect_cb, &resc) == 1);
	assert(resc.n == 1);
	assert(resc.pkts[0].repaired == 0 && resc.pkts[0].preamble_rescued == 1);
	assert(memcmp(resc.pkts[0].payload, pay0, 10) == 0);

	/* Combined: damaged preamble + 1-bit payload flip on Packet 0 -> rescued AND Chase-1 repaired! */
	flip_weak(burst, llr, p0_start + 8 + 40 + 9 + 25, 0.03f);
	struct pkt_collect both = { 0 };

	assert(esb_scan_known_chase(burst, llr, pos, &scfg, &ka, 1, &skip, 1, 2, collect_cb, &both) == 1);
	assert(both.n == 1);
	assert(both.pkts[0].repaired == 1 && both.pkts[0].preamble_rescued == 1);
	assert(memcmp(both.pkts[0].payload, pay0, 10) == 0);

	printf("  [PASS] preamble-damaged Packet 0 rescue (0-flip + combined Chase-1, zero dup)\n");
}

int main(void)
{
	printf("esb_demod_chase_check:\n");
	test_crc16_syndrome_linearity();
	test_prefilter_and_gaussian_mf_gain();
	test_chase1_chase2_known_addresses();
	test_chase_unknown_and_noise_zero_false_devices();
	test_preamble_damaged_packet0_rescue();
	printf("esb_demod_chase_check: ALL PASS\n");
	return 0;
}
