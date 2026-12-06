// SPDX-License-Identifier: MIT
/* C11 ASAN+UBSAN unit tests for T0-04:
 *   1. Detector skirt-bypass (+-2..+-4 MHz) next to a strong blocker (single-RX & dual-RX),
 *      plus zero-ghost check on strong blocker alone.
 *   2. Local quiet-neighbor OS-CFAR floor accuracy (immune to localized interferers lifting
 *      global sr[4], rejects true whole-band broadband lift, protects +-2 MHz neighbor floor).
 *   3. dead_ch throttling trap regression (pure scheduling helper + live-mode esb_pipe recovery
 *      after 24 failed bursts).
 *   4. Weak-segment boundary preservation in esb_demod_segments (low-SNR packet sharing burst
 *      with strong monitor ACK, PA ramp-up/down + noise spike, and partial-block edges). */
#define _GNU_SOURCE
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esb.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static uint32_t rng_state = 0x12345678u;

static float rand_uniform(void)
{
	uint32_t x = rng_state;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	rng_state = x;
	return (float)(x >> 8) * (1.0f / 16777216.0f);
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

static uint32_t pack14_f(float vi, float vq)
{
	int ii = (int)lrintf(vi);
	int iq = (int)lrintf(vq);

	if (ii > 8191) ii = 8191;
	else if (ii < -8192) ii = -8192;
	if (iq > 8191) iq = 8191;
	else if (iq < -8192) iq = -8192;
	return (((uint32_t)ii & 0x3fffu) << 16) | ((uint32_t)iq & 0x3fffu);
}

struct burst_rec {
	int ch_hits[ESB_NCHAN];
	int total;
};

static void rec_burst(void *ctx, const struct esb_burst *b)
{
	struct burst_rec *r = ctx;

	if (b->channel >= 0 && b->channel < ESB_NCHAN)
		r->ch_hits[b->channel]++;
	r->total++;
}

static void fill_noise_slice(uint32_t *slice, int dual_rx, float sigma)
{
	if (!dual_rx) {
		for (int i = 0; i < ESB_SLICE_SAMPLES; i++) {
			float gi, gq;

			rand_gauss2(&gi, &gq);
			slice[i] = pack14_f(sigma * gi, sigma * gq);
		}
	} else {
		/* Dual-RX interleaved beats: [p0_0, p0_1, p1_0, p1_1] per 2 time samples. */
		int ns = ESB_SLICE_SAMPLES / 2;

		for (int i = 0; i < ns; i += 2) {
			uint32_t *beat = slice + 2 * i;

			for (int k = 0; k < 2; k++) {
				float g0i, g0q, g1i, g1q;

				rand_gauss2(&g0i, &g0q);
				rand_gauss2(&g1i, &g1q);
				beat[k] = pack14_f(sigma * g0i, sigma * g0q);
				beat[2 + k] = pack14_f(sigma * g1i, sigma * g1q);
			}
		}
	}
}

static void fill_two_tones_slice(uint32_t *slice, int dual_rx, double fs, double lo_hz,
				 int ch_a, float amp_a, int ch_b, float amp_b, float sigma,
				 uint64_t sample_base)
{
	double fa = esb_channel_hz(ch_a) - lo_hz;
	double fb = ch_b >= 0 ? (esb_channel_hz(ch_b) - lo_hz) : 0.0;
	int ns = dual_rx ? (ESB_SLICE_SAMPLES / 2) : ESB_SLICE_SAMPLES;

	for (int i = 0; i < ns; i++) {
		double t = (double)(sample_base + (uint64_t)i) / fs;
		double pha = 2.0 * M_PI * fa * t;
		float si = amp_a * (float)cos(pha);
		float sq = amp_a * (float)sin(pha);

		if (ch_b >= 0 && amp_b > 0.0f) {
			double phb = 2.0 * M_PI * fb * t;

			si += amp_b * (float)cos(phb);
			sq += amp_b * (float)sin(phb);
		}
		if (!dual_rx) {
			float gi, gq;

			rand_gauss2(&gi, &gq);
			slice[i] = pack14_f(si + sigma * gi, sq + sigma * gq);
		} else {
			float g0i, g0q, g1i, g1q;

			rand_gauss2(&g0i, &g0q);
			rand_gauss2(&g1i, &g1q);
			int beat_idx = (i >> 1) * 4;
			int k = i & 1;

			slice[beat_idx + k] = pack14_f(si + sigma * g0i, sq + sigma * g0q);
			slice[beat_idx + 2 + k] = pack14_f(si + sigma * g1i, sq + sigma * g1q);
		}
	}
}

/* 1. Strong blocker + weak signal at +-2, +-3, +-4 MHz (single-RX & dual-RX), plus zero ghosts. */
static void test_skirt_bypass_pm2_to_pm4_strong_blocker(void)
{
	const double fs = 160e6;
	const double lo = ESB_LO_WIDE_HZ;
	const float sigma = 16.0f;
	uint32_t *slice = malloc(ESB_SLICE_SAMPLES * sizeof(uint32_t));

	assert(slice != NULL);

	for (int dual = 0; dual <= 1; dual++) {
		struct esb_detect_cfg cfg = {
			.fs = fs,
			.lo_hz = lo,
			.open_db = 10.0f,
			.strong_db = 14.0f,
			.max_us = 1600.0,
			.dual_rx = dual,
		};
		struct burst_rec rec = { 0 };
		struct esb_detect *d = esb_detect_new(&cfg, rec_burst, &rec);

		assert(d != NULL);
		int stride = esb_detect_stride(d);
		int ns = dual ? (ESB_SLICE_SAMPLES / 2) : ESB_SLICE_SAMPLES;
		uint64_t look_idx = 0;

		/* Prime noise floor (55 quiet looks). */
		for (int k = 0; k < 55; k++, look_idx++) {
			fill_noise_slice(slice, dual, sigma);
			esb_detect_slice(d, look_idx * (uint64_t)stride, slice);
		}

		/* Strong blocker ONLY on ch 40 (amp=3200, ~+46 dB): must emit ZERO +-1..+-4 MHz ghosts. */
		memset(&rec, 0, sizeof(rec));
		for (int k = 0; k < 8; k++, look_idx++) {
			uint64_t seq = look_idx * (uint64_t)stride;

			fill_two_tones_slice(slice, dual, fs, lo, 40, 3200.0f, -1, 0.0f, sigma,
					     seq * (uint64_t)ns);
			esb_detect_slice(d, seq, slice);
		}
		for (int k = 0; k < 8; k++, look_idx++) {
			fill_noise_slice(slice, dual, sigma);
			esb_detect_slice(d, look_idx * (uint64_t)stride, slice);
		}
		assert(rec.ch_hits[40] >= 1);
		for (int off = -4; off <= 4; off++) {
			if (off != 0)
				assert(rec.ch_hits[40 + off] == 0);
		}

		/* Strong blocker (amp=3200) on ch 40 + Weak ESB signal (amp=180 = -25 dB rel, +21 dB SNR)
		 * at EVERY offset +-2, +-3, +-4 MHz: old skirt_thr[2..4] blinded ALL six! */
		static const int offs[6] = { -4, -3, -2, 2, 3, 4 };

		for (int oi = 0; oi < 6; oi++) {
			int wch = 40 + offs[oi];

			memset(&rec, 0, sizeof(rec));
			for (int k = 0; k < 8; k++, look_idx++) {
				uint64_t seq = look_idx * (uint64_t)stride;

				fill_two_tones_slice(slice, dual, fs, lo, 40, 3200.0f, wch, 180.0f, sigma,
						     seq * (uint64_t)ns);
				esb_detect_slice(d, seq, slice);
			}
			for (int k = 0; k < 8; k++, look_idx++) {
				fill_noise_slice(slice, dual, sigma);
				esb_detect_slice(d, look_idx * (uint64_t)stride, slice);
			}
			assert(rec.ch_hits[40] >= 1);
			assert(rec.ch_hits[wch] >= 1);
		}

		/* Tracked-channel skirt-bypass on ch 42 (+2 MHz) with even weaker signal (-28 dB rel). */
		esb_detect_set_tracked(d, 1ull << 42, 0ull);
		memset(&rec, 0, sizeof(rec));
		for (int k = 0; k < 8; k++, look_idx++) {
			uint64_t seq = look_idx * (uint64_t)stride;

			fill_two_tones_slice(slice, dual, fs, lo, 40, 3200.0f, 42, 125.0f, sigma,
					     seq * (uint64_t)ns);
			esb_detect_slice(d, seq, slice);
		}
		for (int k = 0; k < 8; k++, look_idx++) {
			fill_noise_slice(slice, dual, sigma);
			esb_detect_slice(d, look_idx * (uint64_t)stride, slice);
		}
		assert(rec.ch_hits[42] >= 1);

		esb_detect_free(d);
	}
	free(slice);
}

/* 2. Local CFAR accuracy: localized broadband lift doesn't blind quiet channels,
 *    whole-band lift still suppresses noise, and +-2 MHz floor is protected from strong TX. */
static void test_local_cfar_floor_accuracy(void)
{
	const double fs = 160e6;
	const double lo = ESB_LO_WIDE_HZ;
	const float sigma = 16.0f;
	struct esb_detect_cfg cfg = {
		.fs = fs,
		.lo_hz = lo,
		.open_db = 10.0f,
		.strong_db = 14.0f,
		.max_us = 1600.0,
		.dual_rx = 0,
	};
	struct burst_rec rec = { 0 };
	struct esb_detect *d = esb_detect_new(&cfg, rec_burst, &rec);

	assert(d != NULL);
	uint32_t *slice = malloc(ESB_SLICE_SAMPLES * sizeof(uint32_t));

	assert(slice != NULL);
	int stride = esb_detect_stride(d);
	uint64_t look_idx = 0;

	/* Prime noise floor. */
	for (int k = 0; k < 55; k++, look_idx++) {
		fill_noise_slice(slice, 0, sigma);
		esb_detect_slice(d, look_idx * (uint64_t)stride, slice);
	}
	float base_fl42 = esb_detect_floor(d, 42);
	float base_fl38 = esb_detect_floor(d, 38);

	assert(base_fl42 > 0.0f && base_fl38 > 0.0f);

	/* Part A: Localized interferers on 6 lower-band strided bins (driving global sr[4] lift > 2x)
	 * while a weak +11.5 dB burst sits in the quiet upper band at ch 100 (local CFAR ~1.0). */
	memset(&rec, 0, sizeof(rec));
	double f_weak = esb_channel_hz(100) - lo;
	/* 6 tones placed directly on strided global-lift probe bins (b = 8 + 16*k, k=0..5 -> -75..-25 MHz) */
	double f_jam[6];

	for (int j = 0; j < 6; j++) {
		int b = 8 + 16 * j;

		f_jam[j] = ((double)b - 128.0) * (fs / 256.0);
	}
	/* Weak tone amplitude: bin noise power ~ (sigma^2 / 256) * 3 = ~3.0 (wait: normalized by 1/N).
	 * With sigma=16 (total I/Q power 2*sigma^2 = 512), 3-bin noise floor ~ 512 * 3/256 = 6.0;
	 * amplitude 9.5 -> power ~ 90.25 -> SNR ~ 15x (+11.8 dB), which global lift > 2x would kill! */
	for (int k = 0; k < 10; k++, look_idx++) {
		uint64_t seq = look_idx * (uint64_t)stride;
		uint64_t base = seq * (uint64_t)ESB_SLICE_SAMPLES;

		for (int i = 0; i < ESB_SLICE_SAMPLES; i++) {
			double t = (double)(base + (uint64_t)i) / fs;
			float gi, gq;

			rand_gauss2(&gi, &gq);
			float si = sigma * gi + 10.5f * (float)cos(2.0 * M_PI * f_weak * t);
			float sq = sigma * gq + 10.5f * (float)sin(2.0 * M_PI * f_weak * t);

			for (int j = 0; j < 6; j++) {
				double ph = 2.0 * M_PI * f_jam[j] * t;

				si += 120.0f * (float)cos(ph);
				sq += 120.0f * (float)sin(ph);
			}
			slice[i] = pack14_f(si, sq);
		}
		esb_detect_slice(d, seq, slice);
	}
	for (int k = 0; k < 8; k++, look_idx++) {
		fill_noise_slice(slice, 0, sigma);
		esb_detect_slice(d, look_idx * (uint64_t)stride, slice);
	}
	assert(rec.ch_hits[100] >= 1);

	/* Part B: True whole-band +14 dB broadband floor lift (no ESB signals):
	 * local CFAR must reject false noise bursts across the band. */
	memset(&rec, 0, sizeof(rec));
	for (int k = 0; k < 12; k++, look_idx++) {
		fill_noise_slice(slice, 0, sigma * 5.0f);
		esb_detect_slice(d, look_idx * (uint64_t)stride, slice);
	}
	for (int k = 0; k < 8; k++, look_idx++) {
		fill_noise_slice(slice, 0, sigma);
		esb_detect_slice(d, look_idx * (uint64_t)stride, slice);
	}
	assert(rec.total == 0);

	/* Re-settle noise floor then verify Part C: continuous strong carrier on ch 40 must NOT
	 * inflate +-2 MHz neighbor floors (ch 38 & ch 42) via busy[c+-2] protection. */
	for (int k = 0; k < 200; k++, look_idx++) {
		fill_noise_slice(slice, 0, sigma);
		esb_detect_slice(d, look_idx * (uint64_t)stride, slice);
	}
	base_fl42 = esb_detect_floor(d, 42);
	base_fl38 = esb_detect_floor(d, 38);
	for (int k = 0; k < 160; k++, look_idx++) {
		uint64_t seq = look_idx * (uint64_t)stride;

		fill_two_tones_slice(slice, 0, fs, lo, 40, 3200.0f, -1, 0.0f, sigma,
				     seq * (uint64_t)ESB_SLICE_SAMPLES);
		esb_detect_slice(d, seq, slice);
	}
	float after_fl42 = esb_detect_floor(d, 42);
	float after_fl38 = esb_detect_floor(d, 38);

	assert(after_fl42 < 2.0f * base_fl42);
	assert(after_fl38 < 2.0f * base_fl38);

	free(slice);
	esb_detect_free(d);
}

/* 3. dead_ch trap regression: unit-check scheduling helper + live-mode esb_pipe recovery. */
static int push_byte_bits(uint8_t *bits, int at, uint8_t b)
{
	for (int i = 7; i >= 0; i--)
		bits[at++] = (b >> i) & 1u;
	return at;
}

static int build_esb_bits(const uint8_t addr[5], const uint8_t *pay, int plen, int pid, uint8_t *out)
{
	int k = 0;

	k = push_byte_bits(out, k, (addr[0] & 0x80u) ? 0xAAu : 0x55u);
	int body = k;

	for (int i = 0; i < 5; i++)
		k = push_byte_bits(out, k, addr[i]);
	for (int i = 5; i >= 0; i--)
		out[k++] = (uint8_t)((plen >> i) & 1);
	out[k++] = (uint8_t)((pid >> 1) & 1);
	out[k++] = (uint8_t)(pid & 1);
	out[k++] = 1u;
	for (int i = 0; i < plen; i++)
		k = push_byte_bits(out, k, pay[i]);
	uint16_t crc = esb_crc16(out + body, k - body);

	k = push_byte_bits(out, k, (uint8_t)(crc >> 8));
	k = push_byte_bits(out, k, (uint8_t)(crc & 0xffu));
	return k;
}

static void mix_gfsk_2m_into_ring(uint32_t *words, size_t n_words, double fs, double lo_hz,
				  int ch, size_t start_samp, const uint8_t *bits, int nbits, float amp)
{
	const int sps = (int)lrint(fs / 2000000.0);
	const int pad = 4;
	const double df = 320000.0;
	const double f_ch = esb_channel_hz(ch) - lo_hz;
	double ph = 0.0;

	for (int bi = -pad; bi < nbits + pad; bi++) {
		double s = (bi < 0 || bi >= nbits) ? 0.0 : (bits[bi] ? 1.0 : -1.0);

		for (int j = 0; j < sps; j++) {
			size_t idx = start_samp + (size_t)((bi + pad) * sps + j);

			if (idx >= n_words)
				return;
			ph += 2.0 * M_PI * (f_ch + s * df) / fs;
			uint32_t old = words[idx];
			float oi = (float)((int32_t)(old << 2) >> 18);
			float oq = (float)((int32_t)(old << 18) >> 18);

			words[idx] = pack14_f(oi + amp * (float)cos(ph), oq + amp * (float)sin(ph));
		}
	}
}

static void test_dead_ch_trap_regression(void)
{
	/* Part A: Pure scheduling helper verification across idle, moderate, and heavy load. */
	unsigned int m = 0;
	int kept_idle_short = 0, kept_idle_nb = 0, kept_mod_nb = 0, kept_mod_short = 0, kept_heavy_short = 0;

	for (uint64_t cb = 0; cb < 64; cb++) {
		if (!esb_pipe_unprod_drop(1, 0, 0, cb, &m))
			kept_idle_short++;
		if (!esb_pipe_unprod_drop(1, 1, 2, cb, &m))
			kept_idle_nb++;
		if (!esb_pipe_unprod_drop(1, 1, 10, cb, &m))
			kept_mod_nb++;
		if (!esb_pipe_unprod_drop(1, 0, 10, cb, &m))
			kept_mod_short++;
		if (!esb_pipe_unprod_drop(1, 0, 32, cb, &m))
			kept_heavy_short++;
	}
	/* Idle workers (q_tot < 4): 100% kept (never starved by dead_ch!). */
	assert(kept_idle_short == 64);
	assert(kept_idle_nb == 64);
	/* Moderate load (q_tot=10): >=0.5 ms narrowband probes 1-in-2 (50%), short probes 1-in-4 (25%). */
	assert(kept_mod_nb == 32);
	assert(kept_mod_short == 16);
	/* Heavy load (q_tot=32): short clutter throttled to 1-in-16 (6.25%) to protect productive channels. */
	assert(kept_heavy_short == 4);

	/* Part B: Full live-mode esb_pipe (drop_s = 0.25, follow = 1) recovery after 24 failed bursts. */
	const double fs = 40e6;
	const double lo = 2450.5e6;
	const uint32_t n_slices = 1200;
	const uint32_t active_slices = 1100; /* keep < n_slices - 64 so esb_ring_slice never laps seq 0 */
	const size_t n_words = (size_t)n_slices * ESB_SLICE_SAMPLES;
	uint32_t *words = malloc(n_words * sizeof(uint32_t));
	uint32_t *ctrl = malloc(n_slices * sizeof(uint32_t));

	assert(words != NULL && ctrl != NULL);
	for (uint32_t s = 0; s < n_slices; s++) {
		fill_noise_slice(words + (size_t)s * ESB_SLICE_SAMPLES, 0, 20.0f);
		ctrl[s] = (uint32_t)ESB_SLICE_BYTES << 16;
	}

	/* Inject 24 undecodable CW bursts on ch 44 (-6.5 MHz from LO, each 120 us, spaced 1.0 ms apart)
	 * starting at 3 ms to drive wb >= 16, wp == 0 (old code locked ch 44 into dead_ch and dropped
	 * 93.75% of bursts!). */
	const int test_ch = 44;
	double f44 = esb_channel_hz(test_ch) - lo;

	for (int bi = 0; bi < 24; bi++) {
		size_t st = (size_t)llround((0.003 + 0.001 * (double)bi) * fs);
		size_t len = (size_t)llround(0.00012 * fs);

		for (size_t i = 0; i < len && st + i < n_words; i++) {
			double ph = 2.0 * M_PI * f44 * (double)(st + i) / fs;
			uint32_t old = words[st + i];
			float oi = (float)((int32_t)(old << 2) >> 18);
			float oq = (float)((int32_t)(old << 18) >> 18);

			words[st + i] = pack14_f(oi + 400.0f * (float)cos(ph), oq + 400.0f * (float)sin(ph));
		}
	}

	/* Follow immediately with 4 valid 2 Mbps ESB bursts on the exact same ch 44! */
	const uint8_t addr[5] = { 0xE7, 0xA1, 0xB2, 0xC3, 0x55 };
	const uint8_t pay[8] = { 'r', 'e', 'c', 'o', 'v', 'e', 'r', '!' };
	uint8_t fbits[256];

	for (int pi = 0; pi < 4; pi++) {
		int nb = build_esb_bits(addr, pay, sizeof(pay), pi & 3, fbits);
		size_t st = (size_t)llround((0.030 + 0.003 * (double)pi) * fs);

		mix_gfsk_2m_into_ring(words, n_words, fs, lo, test_ch, st, fbits, nb, 320.0f);
	}

	/* Phase 1: stream the first 24 CW bursts (up to 28.5 ms = 560 slices) with final=0,
	 * wait for the worker to drain them so wb >= 16, wp == 0 (proving dead_ch == 1 while
	 * workers are idle), then release Phase 2 containing the 4 valid ESB bursts on ch 44. */
	const uint64_t phase1_slices = 560;
	uint64_t comp = phase1_slices;
	struct esb_ring_view view = {
		.completed = &comp,
		.ctrl = ctrl,
		.slices = (const uint8_t *)words,
		.n_slices = n_slices,
		.slots = 0,
		.final = 0,
		.dual_rx = 0,
	};
	struct esb_pipe_cfg pcfg;

	memset(&pcfg, 0, sizeof(pcfg));
	pcfg.fs = fs;
	pcfg.lo_hz = lo;
	pcfg.workers = 1;
	pcfg.pump_cpu = -1;
	pcfg.follow = 1;
	pcfg.rate_mask = ESB_RATE_MASK_2M;
	esb_scan_cfg_default(&pcfg.scan);
	esb_track_cfg_default(&pcfg.track);
	pcfg.include_payload = 1;
	pcfg.open_db = 10.0f;
	pcfg.strong_db = 14.0f;
	pcfg.drop_s = 0.25; /* LIVE-MODE scheduling enabled! */

	struct esb_pipe *pipe = esb_pipe_new(&pcfg, &view, NULL, NULL, NULL);

	assert(pipe != NULL);
	assert(esb_pipe_start(pipe, 0, 1000000000ull) == 0);

	struct esb_pipe_stats st;
	struct timespec ts = { .tv_nsec = 1000000 }; /* 1 ms */

	for (int wait = 0; wait < 2000; wait++) {
		esb_pipe_stats(pipe, &st);
		if (st.slices >= phase1_slices && st.queued == 0)
			break;
		nanosleep(&ts, NULL);
	}
	assert(st.ch_bursts[test_ch] >= 20);
	assert(st.packets == 0);

	__atomic_store_n(&comp, active_slices, __ATOMIC_RELEASE);
	esb_pipe_drain(pipe, active_slices);

	esb_pipe_stats(pipe, &st);
	assert(st.ch_bursts[test_ch] >= 28);
	assert(st.packets >= 4);
	assert(st.devices_confirmed == 1);

	esb_pipe_free(pipe);
	free(ctrl);
	free(words);
}

/* 4. Weak-segment boundary preservation in esb_demod_segments(). */
static void test_weak_segment_boundary_preservation(void)
{
	/* Part A: Strong +30 dB monitor ACK sharing a burst with a weak +4.5 dB camera packet
	 * (2.8x noise_floor < old q_thr 3.5x which dropped the weak packet completely). */
	const int nf1 = 4096;
	float *freq1 = calloc((size_t)nf1, sizeof(float));
	float *pwr1 = calloc((size_t)nf1, sizeof(float));

	assert(freq1 != NULL && pwr1 != NULL);
	for (int i = 0; i < nf1; i++) {
		pwr1[i] = 10.0f;
		freq1[i] = 0.0f;
	}
	for (int i = 128; i < 704; i++) {
		pwr1[i] = 10000.0f;
		freq1[i] = -0.12f + ((i & 4) ? 0.25f : -0.25f);
	}
	for (int i = 1280; i < 2688; i++) {
		pwr1[i] = 28.0f;
		freq1[i] = 0.10f + ((i & 4) ? 0.25f : -0.25f);
	}
	struct esb_demod_seg segs[ESB_DEMOD_SEGS_MAX];
	int ns1 = esb_demod_segments(freq1, pwr1, nf1, 10.0f, segs, ESB_DEMOD_SEGS_MAX);

	assert(ns1 == 2);
	assert(segs[0].first <= 128 && segs[0].last >= 704);
	assert(fabs(segs[0].mean_freq - (-0.12)) < 0.03);
	assert(segs[1].first <= 1280 && segs[1].last >= 2688);
	assert(fabs(segs[1].mean_freq - 0.10) < 0.03);
	assert(segs[1].p_thr <= 25.0f);
	free(freq1);
	free(pwr1);

	/* Part B: Weak burst with PA ramp-up preamble, mid-packet noise spike (old 0.20*peak_p=44
	 * trimmed both ramp-up preamble and ramp-down CRC tail!), and fading CRC tail. */
	const int nf2 = 2400;
	float *freq2 = calloc((size_t)nf2, sizeof(float));
	float *pwr2 = calloc((size_t)nf2, sizeof(float));

	assert(freq2 != NULL && pwr2 != NULL);
	for (int i = 0; i < nf2; i++)
		pwr2[i] = 10.0f;
	for (int i = 300; i < 340; i++) {
		pwr2[i] = 24.0f;
		freq2[i] = (i & 4) ? 0.25f : -0.25f;
	}
	for (int i = 340; i < 1500; i++) {
		pwr2[i] = 45.0f;
		freq2[i] = (i & 4) ? 0.25f : -0.25f;
	}
	pwr2[900] = 220.0f; /* single noise/interference spike inside weak packet */
	for (int i = 1500; i < 1564; i++) {
		pwr2[i] = 24.0f;
		freq2[i] = (i & 4) ? 0.25f : -0.25f;
	}
	int ns2 = esb_demod_segments(freq2, pwr2, nf2, 10.0f, segs, ESB_DEMOD_SEGS_MAX);

	assert(ns2 == 1);
	assert(segs[0].first <= 300);
	assert(segs[0].last >= 1564);
	assert(segs[0].p_thr <= 22.0f);
	free(freq2);
	free(pwr2);

	/* Part C: Partial-block weak preamble and trailing CRC edges (starting/ending mid-64-sample block)
	 * must survive via the 1-block quiet-boundary guard. */
	const int nf3 = 2400;
	float *freq3 = calloc((size_t)nf3, sizeof(float));
	float *pwr3 = calloc((size_t)nf3, sizeof(float));

	assert(freq3 != NULL && pwr3 != NULL);
	for (int i = 0; i < nf3; i++)
		pwr3[i] = 10.0f;
	for (int i = 352; i < 1620; i++) {
		pwr3[i] = 30.0f;
		freq3[i] = (i & 4) ? 0.25f : -0.25f;
	}
	int ns3 = esb_demod_segments(freq3, pwr3, nf3, 10.0f, segs, ESB_DEMOD_SEGS_MAX);

	assert(ns3 == 1);
	assert(segs[0].first <= 352);
	assert(segs[0].last >= 1620);
	free(freq3);
	free(pwr3);
}

int main(void)
{
	test_skirt_bypass_pm2_to_pm4_strong_blocker();
	test_local_cfar_floor_accuracy();
	test_dead_ch_trap_regression();
	test_weak_segment_boundary_preservation();
	puts("esb_detect_check: ALL PASS");
	return 0;
}
