// SPDX-License-Identifier: MIT
/* Wideband 126-channel short-burst detector for nRF24/ESB/XN297 (esb.h).
 *
 * Uses an in-place split-rail radix-2 DIT FFT (256-pt at 160 Msps = 625 kHz bins; 128-pt at 80;
 * 64-pt at 40) with a 4-term Blackman-Harris window (-92 dB sidelobes) and ARM64 NEON stages.
 * Takes 1 look every 25.6 us (every 2nd slice at 160 Msps = 39k FFTs/s -> fits comfortably on a
 * single Cortex-A53 core while catching even the shortest 36.5 us 2 Mbps ACK and giving ~6-7 looks
 * on a 32-byte 2 Mbps packet).
 *
 * Per-bin noise floor uses the lower-quartile estimator (same as sniffer/src/detect.c and
 * elrs/src/detect.c) updated branchlessly every 2nd look so bursts never pull the floor up and
 * gain steps settle within ~6 ms.
 * Channel floors are published atomically for race-free stats/worker reads.
 * IQ mirror images around the LO are rejected via conjugate spectral coherence.
 */
#include <math.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif

#include "esb.h"

#define N_MAX 256
#define HALF_BINS 1			/* 3 bins per channel = 1.875 MHz (covers 250k/1M/2M) */
#define QUARTER 0.2877f			/* 2-DoF chi-squared 25th percentile (-ln(0.75)) */
#define QUARTER_DUAL 0.4806f		/* 4-DoF Erlang-2 25th percentile ((1+2q)e^-2q = 0.75) */
#define ETA 0.065f			/* updated every 4th look (153.6 us @ 160M) -> -11.4 dB settles in ~8 ms */
#define LOOK_S 25.6e-6			/* 25.6 us @ 40/80 Msps; 38.4 us (stride 3) @ 160 Msps */
#define QUIET_LOOKS 5			/* ~128-192 us quiet closes burst (bridges 1-pkt fades on -74 dBm video) */
#define KEEP_DB 3.5f
#define KEEP_MIN 1.5f
#define IMAGE_OVER 12.0f
#define IMAGE_COHERENCE2 0.30f
#define PRIME_LOOKS 48			/* ~1.84 ms @ 160 Msps (1.23 ms @ 40/80) noise floor priming */
#define WIDE_MIN_SPAN 12		/* >= 12 MHz contiguous active span = wideband (20/40 MHz Wi-Fi) */
#define WIDE_MIN_COUNT 10		/* at least 10 active channels in that span */
#define WIDE_FLAT_MIN 6			/* >= 6 channels within 10 dB of peak = flat wideband OFDM (weak Wi-Fi) */
#define WIDE_SPIKE_RATIO 25.0f		/* keep narrowband ESB burst sitting >= +14.0 dB above wideband median */
#define WIDE_OPEN_RATIO 4.0f		/* keep already-open narrowband burst alive if >= +6.0 dB above Wi-Fi */
#define CLIP_LEVEL 7800.0f		/* near full-scale (8191) threshold for sustained clip counter */
#define HOT_LEVEL 3800.0f		/* 1 rung (+5.8 dB = 1.95x) maps 3800 -> 7410 < CLIP_LEVEL */
#define FULL_SCALE_PWR_F (8192.0f * 8192.0f)

struct esb_open {
	int open, n_active, strong;
	uint64_t first, last;
	double power, sum_p0, sum_p1;
	float min_p0, min_p1;
	double own, mirror;
	double dot_re, dot_im;
	double own1, mirror1;
	double dot1_re, dot1_im;
};

struct esb_detect {
	struct esb_detect_cfg cfg;
	esb_burst_fn cb;
	void *ctx;
	int dual_rx;
	int slice_samples;		/* time samples per slice per path (1024 dual-RX, 2048 single-RX) */
	int n;				/* FFT size (256 @ 160, 128 @ 80, 64 @ 40) */
	int log2n;
	int slice_stride;		/* slices between looks (6/3 @ 160, 2/1 @ 80, 1 @ 40) */
	int looks;			/* looks per inspected slice (1 @ 160/80, 1/2 @ 40) */
	int look_samples;		/* capture samples per look */
	int max_looks;			/* max burst length in looks (~1600 us default) */
	uint16_t bitrev[N_MAX];
	float tw_re[N_MAX / 2], tw_im[N_MAX / 2];
	float tw_stage_re[N_MAX], tw_stage_im[N_MAX];	/* contiguous per-stage twiddles at offset half */
	int centre[ESB_NCHAN];
	int bin_lo[ESB_NCHAN];
	float bin_w0[ESB_NCHAN], bin_w1[ESB_NCHAN];
	int usable[ESB_NCHAN];
	int usable_ch[ESB_NCHAN];	/* compact list of active usable channels */
	int n_usable;
	int esb_bin_lo, esb_bin_hi;	/* shifted FFT bin range covering ESB 2400..2525 MHz (+-1.25 MHz) */
	_Atomic uint64_t focus_lo, focus_hi;	/* 126-bit dynamic track mask (0,0 = all usable) */
	uint64_t cur_focus_lo, cur_focus_hi;
	_Atomic uint64_t tracked_lo, tracked_hi; /* 126-bit confirmed/tracked channels (active even unfocused) */
	uint64_t cur_tracked_lo, cur_tracked_hi;
	_Atomic float req_open_db;		/* > 0 when caller requests dynamic open_db update */
	int focused;
	int scan_ch[ESB_NCHAN];		/* currently scanned channel subset (usable_ch or focused) */
	int n_scan;
	float window[N_MAX], scale, keep, quarter_fac;
	float quarter[N_MAX];
	float inv_quarter[N_MAX];	/* precomputed 1.0f / quarter[b] (eliminates per-look fdivs) */
	float ch_qsum[ESB_NCHAN];	/* precomputed quarter[c-1] + quarter[c] + quarter[c+1] */
	float ch_open_thr[ESB_NCHAN];	/* precomputed ch_qsum[ch] * open_db / QUARTER */
	float ch_keep_thr[ESB_NCHAN];	/* precomputed ch_qsum[ch] * keep / QUARTER */
	float ch_inv_floor[ESB_NCHAN];	/* precomputed QUARTER / ch_qsum[ch] */
	_Atomic float ch_floor[ESB_NCHAN];
	float (*prime)[N_MAX];
	float dc_i, dc_q;
	float dc1_i, dc1_q;
	_Atomic int peak;
	_Atomic int clip_looks;
	_Atomic int oob_clip_looks;
	_Atomic int hot_looks;
	_Atomic int peak_ch[2];
	_Atomic int clip_looks_ch[2];
	_Atomic int hot_looks_ch[2];
	_Atomic uint64_t images;
	int primed;
	int n_open;
	int open_ch[ESB_NCHAN];		/* compact list of currently open channels */
	int open_pos[ESB_NCHAN];	/* index into open_ch[], or -1 when closed */
	int had_wide;
	uint64_t last_seq;
	uint8_t wide_prev[ESB_NCHAN];
	/* Persistent zeroed scratch arrays (cleared sparsely per active look instead of 1.6 KB memset). */
	float sc_sig[ESB_NCHAN], sc_ratio[ESB_NCHAN], sc_peak[ESB_NCHAN];
	uint8_t sc_solid[ESB_NCHAN], sc_suppressed[ESB_NCHAN], sc_wide_now[ESB_NCHAN];
	struct esb_open at[ESB_NCHAN];
};

/* Fast in-place split-rail radix-2 DIT FFT:
 * - Stages len=2 and len=4 are specialized with zero twiddle multiplies.
 * - All stages half >= 4 use 4-lane ARM64 NEON vector butterflies. */
static void fast_fft(const struct esb_detect *d, float *restrict re, float *restrict im)
{
	const int n = d->n;

	/* Fused radix-4 pass (stages len=2 and len=4 with zero twiddle multiplies). */
#if defined(__ARM_NEON)
	for (int i = 0; i < n; i += 16) {
		float32x4x4_t xr = vld4q_f32(re + i);
		float32x4x4_t xi = vld4q_f32(im + i);
		float32x4_t t0r = vaddq_f32(xr.val[0], xr.val[1]), t0i = vaddq_f32(xi.val[0], xi.val[1]);
		float32x4_t t1r = vsubq_f32(xr.val[0], xr.val[1]), t1i = vsubq_f32(xi.val[0], xi.val[1]);
		float32x4_t t2r = vaddq_f32(xr.val[2], xr.val[3]), t2i = vaddq_f32(xi.val[2], xi.val[3]);
		float32x4_t t3r = vsubq_f32(xr.val[2], xr.val[3]), t3i = vsubq_f32(xi.val[2], xi.val[3]);
		float32x4x4_t or_ = { .val = { vaddq_f32(t0r, t2r), vaddq_f32(t1r, t3i),
					       vsubq_f32(t0r, t2r), vsubq_f32(t1r, t3i) } };
		float32x4x4_t oi = { .val = { vaddq_f32(t0i, t2i), vsubq_f32(t1i, t3r),
					      vsubq_f32(t0i, t2i), vaddq_f32(t1i, t3r) } };

		vst4q_f32(re + i, or_);
		vst4q_f32(im + i, oi);
	}
#else
	for (int i = 0; i < n; i += 4) {
		float x0r = re[i], x0i = im[i];
		float x1r = re[i + 1], x1i = im[i + 1];
		float x2r = re[i + 2], x2i = im[i + 2];
		float x3r = re[i + 3], x3i = im[i + 3];
		float t0r = x0r + x1r, t0i = x0i + x1i;
		float t1r = x0r - x1r, t1i = x0i - x1i;
		float t2r = x2r + x3r, t2i = x2i + x3i;
		float t3r = x2r - x3r, t3i = x2i - x3i;

		re[i] = t0r + t2r;
		im[i] = t0i + t2i;
		re[i + 2] = t0r - t2r;
		im[i + 2] = t0i - t2i;
		re[i + 1] = t1r + t3i;
		im[i + 1] = t1i - t3r;
		re[i + 3] = t1r - t3i;
		im[i + 3] = t1i + t3r;
	}
#endif

#if defined(__ARM_NEON)
	/* Specialized stage len=8 (half=4): hoist twiddles once outside the outer loop. */
	if (n >= 8) {
		const float32x4_t wr = vld1q_f32(d->tw_stage_re + 4);
		const float32x4_t wi = vld1q_f32(d->tw_stage_im + 4);

		for (int i = 0; i < n; i += 8) {
			float32x4_t ur = vld1q_f32(re + i), ui = vld1q_f32(im + i);
			float32x4_t vr = vld1q_f32(re + i + 4), vi = vld1q_f32(im + i + 4);
			float32x4_t tr = vmlsq_f32(vmulq_f32(vr, wr), vi, wi);
			float32x4_t ti = vmlaq_f32(vmulq_f32(vr, wi), vi, wr);

			vst1q_f32(re + i, vaddq_f32(ur, tr));
			vst1q_f32(im + i, vaddq_f32(ui, ti));
			vst1q_f32(re + i + 4, vsubq_f32(ur, tr));
			vst1q_f32(im + i + 4, vsubq_f32(ui, ti));
		}
	}
	/* Specialized stage len=16 (half=8): hoist twiddles once outside the outer loop. */
	if (n >= 16) {
		const float32x4_t wr0 = vld1q_f32(d->tw_stage_re + 8), wi0 = vld1q_f32(d->tw_stage_im + 8);
		const float32x4_t wr1 = vld1q_f32(d->tw_stage_re + 12), wi1 = vld1q_f32(d->tw_stage_im + 12);

		for (int i = 0; i < n; i += 16) {
			float32x4_t ur0 = vld1q_f32(re + i), ui0 = vld1q_f32(im + i);
			float32x4_t vr0 = vld1q_f32(re + i + 8), vi0 = vld1q_f32(im + i + 8);
			float32x4_t tr0 = vmlsq_f32(vmulq_f32(vr0, wr0), vi0, wi0);
			float32x4_t ti0 = vmlaq_f32(vmulq_f32(vr0, wi0), vi0, wr0);

			vst1q_f32(re + i, vaddq_f32(ur0, tr0));
			vst1q_f32(im + i, vaddq_f32(ui0, ti0));
			vst1q_f32(re + i + 8, vsubq_f32(ur0, tr0));
			vst1q_f32(im + i + 8, vsubq_f32(ui0, ti0));

			float32x4_t ur1 = vld1q_f32(re + i + 4), ui1 = vld1q_f32(im + i + 4);
			float32x4_t vr1 = vld1q_f32(re + i + 12), vi1 = vld1q_f32(im + i + 12);
			float32x4_t tr1 = vmlsq_f32(vmulq_f32(vr1, wr1), vi1, wi1);
			float32x4_t ti1 = vmlaq_f32(vmulq_f32(vr1, wi1), vi1, wr1);

			vst1q_f32(re + i + 4, vaddq_f32(ur1, tr1));
			vst1q_f32(im + i + 4, vaddq_f32(ui1, ti1));
			vst1q_f32(re + i + 12, vsubq_f32(ur1, tr1));
			vst1q_f32(im + i + 12, vsubq_f32(ui1, ti1));
		}
	}
	/* Fused radix-4 DIT stages for pairs of remaining stages (e.g. len=32+64, len=128+256),
	 * cutting memory passes in half on 256-pt live 160 Msps operation. */
	int len = 32;

	for (; len * 2 <= n; len <<= 2) {
		const int q = len >> 1;			/* quarter of 4*q = len2 */
		const int len2 = len << 1;
		const float *restrict w1r_tab = d->tw_stage_re + q;
		const float *restrict w1i_tab = d->tw_stage_im + q;
		const float *restrict w2r_tab = d->tw_stage_re + len;
		const float *restrict w2i_tab = d->tw_stage_im + len;

		for (int i = 0; i < n; i += len2) {
			float *restrict r0 = re + i, *restrict i0 = im + i;
			float *restrict r1 = r0 + q, *restrict i1 = i0 + q;
			float *restrict r2 = r0 + 2 * q, *restrict i2 = i0 + 2 * q;
			float *restrict r3 = r0 + 3 * q, *restrict i3 = i0 + 3 * q;

			for (int j = 0; j < q; j += 4) {
				float32x4_t w1r = vld1q_f32(w1r_tab + j), w1i = vld1q_f32(w1i_tab + j);
				float32x4_t w2r = vld1q_f32(w2r_tab + j), w2i = vld1q_f32(w2i_tab + j);
				float32x4_t x0r = vld1q_f32(r0 + j), x0i = vld1q_f32(i0 + j);
				float32x4_t x1r = vld1q_f32(r1 + j), x1i = vld1q_f32(i1 + j);
				float32x4_t x2r = vld1q_f32(r2 + j), x2i = vld1q_f32(i2 + j);
				float32x4_t x3r = vld1q_f32(r3 + j), x3i = vld1q_f32(i3 + j);

				float32x4_t u1r = vfmsq_f32(vmulq_f32(x1r, w1r), x1i, w1i);
				float32x4_t u1i = vfmaq_f32(vmulq_f32(x1r, w1i), x1i, w1r);
				float32x4_t u3r = vfmsq_f32(vmulq_f32(x3r, w1r), x3i, w1i);
				float32x4_t u3i = vfmaq_f32(vmulq_f32(x3r, w1i), x3i, w1r);

				float32x4_t a0r = vaddq_f32(x0r, u1r), a0i = vaddq_f32(x0i, u1i);
				float32x4_t a1r = vsubq_f32(x0r, u1r), a1i = vsubq_f32(x0i, u1i);
				float32x4_t b0r = vaddq_f32(x2r, u3r), b0i = vaddq_f32(x2i, u3i);
				float32x4_t b1r = vsubq_f32(x2r, u3r), b1i = vsubq_f32(x2i, u3i);

				float32x4_t v0r = vfmsq_f32(vmulq_f32(b0r, w2r), b0i, w2i);
				float32x4_t v0i = vfmaq_f32(vmulq_f32(b0r, w2i), b0i, w2r);
				float32x4_t t1r = vfmsq_f32(vmulq_f32(b1r, w2r), b1i, w2i);
				float32x4_t t1i = vfmaq_f32(vmulq_f32(b1r, w2i), b1i, w2r);

				vst1q_f32(r0 + j, vaddq_f32(a0r, v0r));
				vst1q_f32(i0 + j, vaddq_f32(a0i, v0i));
				vst1q_f32(r2 + j, vsubq_f32(a0r, v0r));
				vst1q_f32(i2 + j, vsubq_f32(a0i, v0i));
				vst1q_f32(r1 + j, vaddq_f32(a1r, t1i));
				vst1q_f32(i1 + j, vsubq_f32(a1i, t1r));
				vst1q_f32(r3 + j, vsubq_f32(a1r, t1i));
				vst1q_f32(i3 + j, vaddq_f32(a1i, t1r));
			}
		}
	}
	for (; len <= n; len <<= 1) {
		const int half = len >> 1;
		const float *restrict wr_tab = d->tw_stage_re + half;
		const float *restrict wi_tab = d->tw_stage_im + half;

		for (int i = 0; i < n; i += len) {
			float *restrict r0 = re + i;
			float *restrict i0 = im + i;
			float *restrict r1 = r0 + half;
			float *restrict i1 = i0 + half;

			for (int j = 0; j < half; j += 4) {
				float32x4_t wr = vld1q_f32(wr_tab + j);
				float32x4_t wi = vld1q_f32(wi_tab + j);
				float32x4_t ur = vld1q_f32(r0 + j);
				float32x4_t ui = vld1q_f32(i0 + j);
				float32x4_t vr = vld1q_f32(r1 + j);
				float32x4_t vi = vld1q_f32(i1 + j);
				float32x4_t tr = vfmsq_f32(vmulq_f32(vr, wr), vi, wi);
				float32x4_t ti = vfmaq_f32(vmulq_f32(vr, wi), vi, wr);

				vst1q_f32(r0 + j, vaddq_f32(ur, tr));
				vst1q_f32(i0 + j, vaddq_f32(ui, ti));
				vst1q_f32(r1 + j, vsubq_f32(ur, tr));
				vst1q_f32(i1 + j, vsubq_f32(ui, ti));
			}
		}
	}
#else
	for (int len = 8; len <= n; len <<= 1) {
		const int half = len >> 1;
		const float *restrict wr_tab = d->tw_stage_re + half;
		const float *restrict wi_tab = d->tw_stage_im + half;

		for (int i = 0; i < n; i += len) {
			float *restrict r0 = re + i;
			float *restrict i0 = im + i;
			float *restrict r1 = r0 + half;
			float *restrict i1 = i0 + half;

			for (int j = 0; j < half; j++) {
				float wr = wr_tab[j], wi = wi_tab[j];
				float vr = r1[j], vi = i1[j];
				float tr = vr * wr - vi * wi;
				float ti = vr * wi + vi * wr;
				float ur = r0[j], ui = i0[j];

				r0[j] = ur + tr;
				i0[j] = ui + ti;
				r1[j] = ur - tr;
				i1[j] = ui - ti;
			}
		}
	}
#endif
}

/* Fused dual-path split-rail FFT: shares every twiddle load across path 0 and path 1
 * and interleaves independent butterflies to hide Cortex-A53 NEON FMA latency. */
static void fast_fft_dual(const struct esb_detect *d,
			  float *restrict re0, float *restrict im0,
			  float *restrict re1, float *restrict im1)
{
#if defined(__ARM_NEON)
	const int n = d->n;

	for (int i = 0; i < n; i += 16) {
		float32x4x4_t ar = vld4q_f32(re0 + i), ai = vld4q_f32(im0 + i);
		float32x4x4_t br = vld4q_f32(re1 + i), bi = vld4q_f32(im1 + i);

		float32x4_t a0r = vaddq_f32(ar.val[0], ar.val[1]), a0i = vaddq_f32(ai.val[0], ai.val[1]);
		float32x4_t a1r = vsubq_f32(ar.val[0], ar.val[1]), a1i = vsubq_f32(ai.val[0], ai.val[1]);
		float32x4_t a2r = vaddq_f32(ar.val[2], ar.val[3]), a2i = vaddq_f32(ai.val[2], ai.val[3]);
		float32x4_t a3r = vsubq_f32(ar.val[2], ar.val[3]), a3i = vsubq_f32(ai.val[2], ai.val[3]);

		float32x4_t b0r = vaddq_f32(br.val[0], br.val[1]), b0i = vaddq_f32(bi.val[0], bi.val[1]);
		float32x4_t b1r = vsubq_f32(br.val[0], br.val[1]), b1i = vsubq_f32(bi.val[0], bi.val[1]);
		float32x4_t b2r = vaddq_f32(br.val[2], br.val[3]), b2i = vaddq_f32(bi.val[2], bi.val[3]);
		float32x4_t b3r = vsubq_f32(br.val[2], br.val[3]), b3i = vsubq_f32(bi.val[2], bi.val[3]);

		float32x4x4_t oar = { .val = { vaddq_f32(a0r, a2r), vaddq_f32(a1r, a3i),
					       vsubq_f32(a0r, a2r), vsubq_f32(a1r, a3i) } };
		float32x4x4_t oai = { .val = { vaddq_f32(a0i, a2i), vsubq_f32(a1i, a3r),
					       vsubq_f32(a0i, a2i), vaddq_f32(a1i, a3r) } };
		float32x4x4_t obr = { .val = { vaddq_f32(b0r, b2r), vaddq_f32(b1r, b3i),
					       vsubq_f32(b0r, b2r), vsubq_f32(b1r, b3i) } };
		float32x4x4_t obi = { .val = { vaddq_f32(b0i, b2i), vsubq_f32(b1i, b3r),
					       vsubq_f32(b0i, b2i), vaddq_f32(b1i, b3r) } };

		vst4q_f32(re0 + i, oar);
		vst4q_f32(im0 + i, oai);
		vst4q_f32(re1 + i, obr);
		vst4q_f32(im1 + i, obi);
	}
	if (n >= 8) {
		const float32x4_t wr = vld1q_f32(d->tw_stage_re + 4);
		const float32x4_t wi = vld1q_f32(d->tw_stage_im + 4);

		for (int i = 0; i < n; i += 8) {
			float32x4_t u0r = vld1q_f32(re0 + i), u0i = vld1q_f32(im0 + i);
			float32x4_t v0r = vld1q_f32(re0 + i + 4), v0i = vld1q_f32(im0 + i + 4);
			float32x4_t u1r = vld1q_f32(re1 + i), u1i = vld1q_f32(im1 + i);
			float32x4_t v1r = vld1q_f32(re1 + i + 4), v1i = vld1q_f32(im1 + i + 4);

			float32x4_t t0r = vmlsq_f32(vmulq_f32(v0r, wr), v0i, wi);
			float32x4_t t0i = vmlaq_f32(vmulq_f32(v0r, wi), v0i, wr);
			float32x4_t t1r = vmlsq_f32(vmulq_f32(v1r, wr), v1i, wi);
			float32x4_t t1i = vmlaq_f32(vmulq_f32(v1r, wi), v1i, wr);

			vst1q_f32(re0 + i, vaddq_f32(u0r, t0r));
			vst1q_f32(im0 + i, vaddq_f32(u0i, t0i));
			vst1q_f32(re0 + i + 4, vsubq_f32(u0r, t0r));
			vst1q_f32(im0 + i + 4, vsubq_f32(u0i, t0i));
			vst1q_f32(re1 + i, vaddq_f32(u1r, t1r));
			vst1q_f32(im1 + i, vaddq_f32(u1i, t1i));
			vst1q_f32(re1 + i + 4, vsubq_f32(u1r, t1r));
			vst1q_f32(im1 + i + 4, vsubq_f32(u1i, t1i));
		}
	}
	if (n >= 16) {
		const float32x4_t wr0 = vld1q_f32(d->tw_stage_re + 8), wi0 = vld1q_f32(d->tw_stage_im + 8);
		const float32x4_t wr1 = vld1q_f32(d->tw_stage_re + 12), wi1 = vld1q_f32(d->tw_stage_im + 12);

		for (int i = 0; i < n; i += 16) {
			for (int p = 0; p < 2; p++) {
				float *restrict re = p ? re1 : re0;
				float *restrict im = p ? im1 : im0;
				float32x4_t ur0 = vld1q_f32(re + i), ui0 = vld1q_f32(im + i);
				float32x4_t vr0 = vld1q_f32(re + i + 8), vi0 = vld1q_f32(im + i + 8);
				float32x4_t tr0 = vmlsq_f32(vmulq_f32(vr0, wr0), vi0, wi0);
				float32x4_t ti0 = vmlaq_f32(vmulq_f32(vr0, wi0), vi0, wr0);

				vst1q_f32(re + i, vaddq_f32(ur0, tr0));
				vst1q_f32(im + i, vaddq_f32(ui0, ti0));
				vst1q_f32(re + i + 8, vsubq_f32(ur0, tr0));
				vst1q_f32(im + i + 8, vsubq_f32(ui0, ti0));

				float32x4_t ur1 = vld1q_f32(re + i + 4), ui1 = vld1q_f32(im + i + 4);
				float32x4_t vr1 = vld1q_f32(re + i + 12), vi1 = vld1q_f32(im + i + 12);
				float32x4_t tr1 = vmlsq_f32(vmulq_f32(vr1, wr1), vi1, wi1);
				float32x4_t ti1 = vmlaq_f32(vmulq_f32(vr1, wi1), vi1, wr1);

				vst1q_f32(re + i + 4, vaddq_f32(ur1, tr1));
				vst1q_f32(im + i + 4, vaddq_f32(ui1, ti1));
				vst1q_f32(re + i + 12, vsubq_f32(ur1, tr1));
				vst1q_f32(im + i + 12, vsubq_f32(ui1, ti1));
			}
		}
	}
	int len = 32;

	for (; len * 2 <= n; len <<= 2) {
		const int q = len >> 1;
		const int len2 = len << 1;
		const float *restrict w1r_tab = d->tw_stage_re + q;
		const float *restrict w1i_tab = d->tw_stage_im + q;
		const float *restrict w2r_tab = d->tw_stage_re + len;
		const float *restrict w2i_tab = d->tw_stage_im + len;

		for (int i = 0; i < n; i += len2) {
			float *restrict a0r = re0 + i, *restrict a0i = im0 + i;
			float *restrict a1r = a0r + q, *restrict a1i = a0i + q;
			float *restrict a2r = a0r + 2 * q, *restrict a2i = a0i + 2 * q;
			float *restrict a3r = a0r + 3 * q, *restrict a3i = a0i + 3 * q;
			float *restrict b0r = re1 + i, *restrict b0i = im1 + i;
			float *restrict b1r = b0r + q, *restrict b1i = b0i + q;
			float *restrict b2r = b0r + 2 * q, *restrict b2i = b0i + 2 * q;
			float *restrict b3r = b0r + 3 * q, *restrict b3i = b0i + 3 * q;

			for (int j = 0; j < q; j += 4) {
				float32x4_t w1r = vld1q_f32(w1r_tab + j), w1i = vld1q_f32(w1i_tab + j);
				float32x4_t w2r = vld1q_f32(w2r_tab + j), w2i = vld1q_f32(w2i_tab + j);

				/* Path 0 */
				{
					float32x4_t x0r = vld1q_f32(a0r + j), x0i = vld1q_f32(a0i + j);
					float32x4_t x1r = vld1q_f32(a1r + j), x1i = vld1q_f32(a1i + j);
					float32x4_t x2r = vld1q_f32(a2r + j), x2i = vld1q_f32(a2i + j);
					float32x4_t x3r = vld1q_f32(a3r + j), x3i = vld1q_f32(a3i + j);
					float32x4_t u1r = vfmsq_f32(vmulq_f32(x1r, w1r), x1i, w1i);
					float32x4_t u1i = vfmaq_f32(vmulq_f32(x1r, w1i), x1i, w1r);
					float32x4_t u3r = vfmsq_f32(vmulq_f32(x3r, w1r), x3i, w1i);
					float32x4_t u3i = vfmaq_f32(vmulq_f32(x3r, w1i), x3i, w1r);
					float32x4_t p0r = vaddq_f32(x0r, u1r), p0i = vaddq_f32(x0i, u1i);
					float32x4_t p1r = vsubq_f32(x0r, u1r), p1i = vsubq_f32(x0i, u1i);
					float32x4_t q0r = vaddq_f32(x2r, u3r), q0i = vaddq_f32(x2i, u3i);
					float32x4_t q1r = vsubq_f32(x2r, u3r), q1i = vsubq_f32(x2i, u3i);
					float32x4_t v0r = vfmsq_f32(vmulq_f32(q0r, w2r), q0i, w2i);
					float32x4_t v0i = vfmaq_f32(vmulq_f32(q0r, w2i), q0i, w2r);
					float32x4_t t1r = vfmsq_f32(vmulq_f32(q1r, w2r), q1i, w2i);
					float32x4_t t1i = vfmaq_f32(vmulq_f32(q1r, w2i), q1i, w2r);

					vst1q_f32(a0r + j, vaddq_f32(p0r, v0r));
					vst1q_f32(a0i + j, vaddq_f32(p0i, v0i));
					vst1q_f32(a2r + j, vsubq_f32(p0r, v0r));
					vst1q_f32(a2i + j, vsubq_f32(p0i, v0i));
					vst1q_f32(a1r + j, vaddq_f32(p1r, t1i));
					vst1q_f32(a1i + j, vsubq_f32(p1i, t1r));
					vst1q_f32(a3r + j, vsubq_f32(p1r, t1i));
					vst1q_f32(a3i + j, vaddq_f32(p1i, t1r));
				}
				/* Path 1 (reuses w1r, w1i, w2r, w2i in registers) */
				{
					float32x4_t x0r = vld1q_f32(b0r + j), x0i = vld1q_f32(b0i + j);
					float32x4_t x1r = vld1q_f32(b1r + j), x1i = vld1q_f32(b1i + j);
					float32x4_t x2r = vld1q_f32(b2r + j), x2i = vld1q_f32(b2i + j);
					float32x4_t x3r = vld1q_f32(b3r + j), x3i = vld1q_f32(b3i + j);
					float32x4_t u1r = vfmsq_f32(vmulq_f32(x1r, w1r), x1i, w1i);
					float32x4_t u1i = vfmaq_f32(vmulq_f32(x1r, w1i), x1i, w1r);
					float32x4_t u3r = vfmsq_f32(vmulq_f32(x3r, w1r), x3i, w1i);
					float32x4_t u3i = vfmaq_f32(vmulq_f32(x3r, w1i), x3i, w1r);
					float32x4_t p0r = vaddq_f32(x0r, u1r), p0i = vaddq_f32(x0i, u1i);
					float32x4_t p1r = vsubq_f32(x0r, u1r), p1i = vsubq_f32(x0i, u1i);
					float32x4_t q0r = vaddq_f32(x2r, u3r), q0i = vaddq_f32(x2i, u3i);
					float32x4_t q1r = vsubq_f32(x2r, u3r), q1i = vsubq_f32(x2i, u3i);
					float32x4_t v0r = vfmsq_f32(vmulq_f32(q0r, w2r), q0i, w2i);
					float32x4_t v0i = vfmaq_f32(vmulq_f32(q0r, w2i), q0i, w2r);
					float32x4_t t1r = vfmsq_f32(vmulq_f32(q1r, w2r), q1i, w2i);
					float32x4_t t1i = vfmaq_f32(vmulq_f32(q1r, w2i), q1i, w2r);

					vst1q_f32(b0r + j, vaddq_f32(p0r, v0r));
					vst1q_f32(b0i + j, vaddq_f32(p0i, v0i));
					vst1q_f32(b2r + j, vsubq_f32(p0r, v0r));
					vst1q_f32(b2i + j, vsubq_f32(p0i, v0i));
					vst1q_f32(b1r + j, vaddq_f32(p1r, t1i));
					vst1q_f32(b1i + j, vsubq_f32(p1i, t1r));
					vst1q_f32(b3r + j, vsubq_f32(p1r, t1i));
					vst1q_f32(b3i + j, vaddq_f32(p1i, t1r));
				}
			}
		}
	}
	for (; len <= n; len <<= 1) {
		const int half = len >> 1;
		const float *restrict wr_tab = d->tw_stage_re + half;
		const float *restrict wi_tab = d->tw_stage_im + half;

		for (int i = 0; i < n; i += len) {
			float *restrict a0r = re0 + i, *restrict a0i = im0 + i;
			float *restrict a1r = a0r + half, *restrict a1i = a0i + half;
			float *restrict b0r = re1 + i, *restrict b0i = im1 + i;
			float *restrict b1r = b0r + half, *restrict b1i = b0i + half;

			for (int j = 0; j < half; j += 4) {
				float32x4_t wr = vld1q_f32(wr_tab + j), wi = vld1q_f32(wi_tab + j);
				float32x4_t u0r = vld1q_f32(a0r + j), u0i = vld1q_f32(a0i + j);
				float32x4_t v0r = vld1q_f32(a1r + j), v0i = vld1q_f32(a1i + j);
				float32x4_t t0r = vfmsq_f32(vmulq_f32(v0r, wr), v0i, wi);
				float32x4_t t0i = vfmaq_f32(vmulq_f32(v0r, wi), v0i, wr);

				vst1q_f32(a0r + j, vaddq_f32(u0r, t0r));
				vst1q_f32(a0i + j, vaddq_f32(u0i, t0i));
				vst1q_f32(a1r + j, vsubq_f32(u0r, t0r));
				vst1q_f32(a1i + j, vsubq_f32(u0i, t0i));

				float32x4_t u1r = vld1q_f32(b0r + j), u1i = vld1q_f32(b0i + j);
				float32x4_t v1r = vld1q_f32(b1r + j), v1i = vld1q_f32(b1i + j);
				float32x4_t t1r = vfmsq_f32(vmulq_f32(v1r, wr), v1i, wi);
				float32x4_t t1i = vfmaq_f32(vmulq_f32(v1r, wi), v1i, wr);

				vst1q_f32(b0r + j, vaddq_f32(u1r, t1r));
				vst1q_f32(b0i + j, vaddq_f32(u1i, t1i));
				vst1q_f32(b1r + j, vsubq_f32(u1r, t1r));
				vst1q_f32(b1i + j, vsubq_f32(u1i, t1i));
			}
		}
	}
#else
	fast_fft(d, re0, im0);
	fast_fft(d, re1, im1);
#endif
}

static int mask_any(const uint8_t mask[16])
{
	for (int i = 0; i < 16; i++)
		if (mask[i])
			return 1;
	return 0;
}

static void refresh_ch_qsum(struct esb_detect *d)
{
	const float qf = d->quarter_fac;
	const float inv_q = 1.0f / qf;
	const float open_thr = d->cfg.open_db * inv_q;
	const float keep_thr = d->keep * inv_q;

#if defined(__ARM_NEON)
	for (int b = 0; b < d->n; b += 4) {
		float32x4_t qv = vld1q_f32(d->quarter + b);
		float32x4_t iv = vrecpeq_f32(qv);

		iv = vmulq_f32(iv, vrecpsq_f32(qv, iv));
		vst1q_f32(d->inv_quarter + b, iv);
	}
	const float32x4_t v_open = vdupq_n_f32(open_thr);
	const float32x4_t v_keep = vdupq_n_f32(keep_thr);
	const float32x4_t v_q = vdupq_n_f32(qf);
	int ui = 0;

	for (; ui + 4 <= d->n_usable; ui += 4) {
		int c0 = d->usable_ch[ui], c1 = d->usable_ch[ui + 1];
		int c2 = d->usable_ch[ui + 2], c3 = d->usable_ch[ui + 3];
		int b0 = d->centre[c0], b1 = d->centre[c1], b2 = d->centre[c2], b3 = d->centre[c3];
		float qsa[4] = {
			d->quarter[b0 - 1] + d->quarter[b0] + d->quarter[b0 + 1],
			d->quarter[b1 - 1] + d->quarter[b1] + d->quarter[b1 + 1],
			d->quarter[b2 - 1] + d->quarter[b2] + d->quarter[b2 + 1],
			d->quarter[b3 - 1] + d->quarter[b3] + d->quarter[b3 + 1],
		};
		float32x4_t qv = vld1q_f32(qsa);
		float32x4_t ov = vmulq_f32(qv, v_open);
		float32x4_t kv = vmulq_f32(qv, v_keep);
		float32x4_t iv = vrecpeq_f32(qv);

		iv = vmulq_f32(iv, vrecpsq_f32(qv, iv));
		float32x4_t ifv = vmulq_f32(v_q, iv);
		float oa[4], ka[4], ifa[4];

		vst1q_f32(oa, ov);
		vst1q_f32(ka, kv);
		vst1q_f32(ifa, ifv);
		d->ch_qsum[c0] = qsa[0]; d->ch_open_thr[c0] = oa[0]; d->ch_keep_thr[c0] = ka[0]; d->ch_inv_floor[c0] = ifa[0];
		d->ch_qsum[c1] = qsa[1]; d->ch_open_thr[c1] = oa[1]; d->ch_keep_thr[c1] = ka[1]; d->ch_inv_floor[c1] = ifa[1];
		d->ch_qsum[c2] = qsa[2]; d->ch_open_thr[c2] = oa[2]; d->ch_keep_thr[c2] = ka[2]; d->ch_inv_floor[c2] = ifa[2];
		d->ch_qsum[c3] = qsa[3]; d->ch_open_thr[c3] = oa[3]; d->ch_keep_thr[c3] = ka[3]; d->ch_inv_floor[c3] = ifa[3];
	}
	for (; ui < d->n_usable; ui++) {
		int ch = d->usable_ch[ui];
		int c = d->centre[ch];
		float qs = d->quarter[c - 1] + d->quarter[c] + d->quarter[c + 1];

		d->ch_qsum[ch] = qs;
		d->ch_open_thr[ch] = qs * open_thr;
		d->ch_keep_thr[ch] = qs * keep_thr;
		d->ch_inv_floor[ch] = qf / qs;
	}
#else
	for (int b = 0; b < d->n; b++)
		d->inv_quarter[b] = 1.0f / d->quarter[b];
	for (int ui = 0; ui < d->n_usable; ui++) {
		int ch = d->usable_ch[ui];
		int c = d->centre[ch];
		float qs = d->quarter[c - 1] + d->quarter[c] + d->quarter[c + 1];

		d->ch_qsum[ch] = qs;
		d->ch_open_thr[ch] = qs * open_thr;
		d->ch_keep_thr[ch] = qs * keep_thr;
		d->ch_inv_floor[ch] = qf / qs;
	}
#endif
}

static void publish_floors(struct esb_detect *d)
{
	const float inv_q = 1.0f / d->quarter_fac;

	for (int ui = 0; ui < d->n_usable; ui++) {
		int ch = d->usable_ch[ui];

		atomic_store_explicit(&d->ch_floor[ch], d->ch_qsum[ch] * inv_q * d->scale, memory_order_relaxed);
	}
}

static inline void open_add(struct esb_detect *d, int ch)
{
	if (d->open_pos[ch] < 0) {
		d->open_pos[ch] = d->n_open;
		d->open_ch[d->n_open++] = ch;
	}
}

static inline void open_remove(struct esb_detect *d, int ch)
{
	int pos = d->open_pos[ch];

	if (pos >= 0) {
		int last_ch = d->open_ch[--d->n_open];

		d->open_ch[pos] = last_ch;
		d->open_pos[last_ch] = pos;
		d->open_pos[ch] = -1;
	}
}

static void setup_channel_bins(struct esb_detect *d, double lo_hz, int ch_min, int ch_max, int ch_strict)
{
	double bin_hz = d->cfg.fs / (double)d->n;
	int use_mask = mask_any(d->cfg.chan_mask);
	int bmin = (ch_min == 0 && ch_max == 0) ? 0 : ch_min;
	int bmax = (ch_min == 0 && ch_max == 0) ? (ESB_NCHAN - 1) : ch_max;

	if (bmin < 0)
		bmin = 0;
	if (bmax >= ESB_NCHAN)
		bmax = ESB_NCHAN - 1;
	d->cfg.lo_hz = lo_hz;
	d->cfg.band_ch_min = bmin;
	d->cfg.band_ch_max = bmax;
	d->cfg.band_ch_strict = ch_strict ? 1 : 0;

	/* Shifted FFT bin span covering ESB 2400..2525 MHz (+-2 guard bins for ch 0 / ch 125 mainlobes). */
	int blo = d->n / 2 + (int)lrint((ESB_CH0_HZ - lo_hz) / bin_hz) - 2;
	int bhi = d->n / 2 + (int)lrint((esb_channel_hz(ESB_NCHAN - 1) - lo_hz) / bin_hz) + 2;

	if (bhi < 0 || blo >= d->n) {
		d->esb_bin_lo = 1;
		d->esb_bin_hi = 0;
	} else {
		d->esb_bin_lo = blo < 0 ? 0 : blo;
		d->esb_bin_hi = bhi >= d->n ? (d->n - 1) : bhi;
	}

	d->n_usable = 0;
	for (int ch = 0; ch < ESB_NCHAN; ch++) {
		double off = esb_channel_hz(ch) - lo_hz;
		double pos = (double)(d->n / 2) + off / bin_hz;
		int c = d->n / 2 + (int)lrint(off / bin_hz);
		int lo = (int)floor(pos);
		float frac = (float)(pos - (double)lo);
		int user_ok = !use_mask || ((d->cfg.chan_mask[ch >> 3] >> (ch & 7)) & 1u);
		int band_ok = (ch >= bmin && ch <= bmax);
		int allowed = d->cfg.band_ch_strict ? (user_ok && band_ok) : (use_mask ? user_ok : band_ok);

		d->centre[ch] = c;
		d->bin_lo[ch] = lo;
		d->bin_w0[ch] = 1.0f - frac;
		d->bin_w1[ch] = frac;
		/* Keep channel and its ±1 neighbor bins safely inside Nyquist (±0.45 * fs). */
		d->usable[ch] = allowed && fabs(off) <= 0.45 * d->cfg.fs &&
				c - HALF_BINS >= 1 && c + HALF_BINS < d->n - 1 &&
				lo >= 1 && lo + 1 < d->n - 1;
		if (d->usable[ch])
			d->usable_ch[d->n_usable++] = ch;
		else
			atomic_store_explicit(&d->ch_floor[ch], 0.0f, memory_order_relaxed);
	}
	memcpy(d->scan_ch, d->usable_ch, (size_t)d->n_usable * sizeof(d->scan_ch[0]));
	d->n_scan = d->n_usable;
}

struct esb_detect *esb_detect_new(const struct esb_detect_cfg *cfg, esb_burst_fn cb, void *ctx)
{
	struct esb_detect *d = calloc(1, sizeof(*d));
	float sum = 0.0f;

	if (!d)
		return NULL;
	d->cfg = *cfg;
	if (d->cfg.max_us <= 0.0)
		d->cfg.max_us = 3800.0;
	d->cfg.open_db = powf(10.0f, cfg->open_db / 10.0f);
	d->cfg.strong_db = powf(10.0f, cfg->strong_db / 10.0f);
	d->keep = powf(10.0f, (cfg->open_db - KEEP_DB) / 10.0f);
	if (d->keep < KEEP_MIN)
		d->keep = KEEP_MIN;
	if (d->keep > d->cfg.open_db)
		d->keep = d->cfg.open_db;
	d->cb = cb;
	d->ctx = ctx;

	d->dual_rx = cfg->dual_rx ? 1 : 0;
	d->slice_samples = d->dual_rx ? (ESB_SLICE_SAMPLES / 2) : ESB_SLICE_SAMPLES;
	d->quarter_fac = d->dual_rx ? QUARTER_DUAL : QUARTER;

	/* Target 625 kHz bin spacing at any supported rate (256 @ 160, 128 @ 80, 64 @ 40). */
	d->n = (int)lrint(cfg->fs / 625000.0);
	if (d->n < 32 || d->n > N_MAX || (d->n & (d->n - 1))) {
		free(d);
		return NULL;
	}
	{
		double slices_per_look = (cfg->fs * LOOK_S) / (double)d->slice_samples;

		if (cfg->fs >= 150000000.0) {
			/* At 160 Msps: 38.4 us (stride 3) single-RX, 51.2 us (stride 8, 19.5k dual-FFTs/s)
			 * dual-RX -> catches 36 us 2M ACKs and gives 3.1 looks/32B 2M packet on both paths. */
			d->slice_stride = d->dual_rx ? 8 : 3;
			d->looks = 1;
			d->look_samples = d->slice_stride * d->slice_samples;
		} else if (slices_per_look >= 1.5) {
			d->slice_stride = (int)lrint(slices_per_look);
			d->looks = 1;
			d->look_samples = d->slice_stride * d->slice_samples;
		} else {
			d->slice_stride = 1;
			d->looks = (int)lrint((double)d->slice_samples / (cfg->fs * LOOK_S));
			if (d->looks < 1)
				d->looks = 1;
			if (d->looks > d->slice_samples / d->n)
				d->looks = d->slice_samples / d->n;
			d->look_samples = d->slice_samples / d->looks;
		}
	}
	d->max_looks = (int)ceil((d->cfg.max_us * 1e-6 * cfg->fs) / (double)d->look_samples);
	if (d->max_looks < 10)
		d->max_looks = 10;

	d->prime = calloc(PRIME_LOOKS, sizeof(*d->prime));
	if (!d->prime) {
		free(d);
		return NULL;
	}

	d->log2n = 0;
	for (int t = d->n; t > 1; t >>= 1)
		d->log2n++;
	for (int i = 0; i < d->n; i++) {
		int r = 0, x = i;

		for (int b = 0; b < d->log2n; b++) {
			r = (r << 1) | (x & 1);
			x >>= 1;
		}
		d->bitrev[i] = (uint16_t)r;
	}
	for (int k = 0; k < d->n / 2; k++) {
		double a = -6.28318530717958647692 * (double)k / (double)d->n;

		d->tw_re[k] = (float)cos(a);
		d->tw_im[k] = (float)sin(a);
	}
	for (int half = 1; half <= d->n / 2; half <<= 1) {
		int step = d->n / (2 * half);

		for (int j = 0; j < half; j++) {
			d->tw_stage_re[half + j] = d->tw_re[j * step];
			d->tw_stage_im[half + j] = d->tw_im[j * step];
		}
	}

	/* 4-term Blackman-Harris window (~-92 dB sidelobes). */
	for (int i = 0; i < d->n; i++) {
		double a = 6.28318530717958647692 * (double)i / (double)(d->n - 1);
		float w = (float)(0.35875 - 0.48829 * cos(a) + 0.14128 * cos(2.0 * a) - 0.01168 * cos(3.0 * a));

		d->window[i] = w;
		sum += w * w;
	}
	d->scale = 1.0f / (sum * (float)d->n);

	for (int ch = 0; ch < ESB_NCHAN; ch++)
		d->open_pos[ch] = -1;
	setup_channel_bins(d, cfg->lo_hz, cfg->band_ch_min, cfg->band_ch_max, cfg->band_ch_strict);
	return d;
}

void esb_detect_free(struct esb_detect *d)
{
	if (!d)
		return;
	free(d->prime);
	free(d);
}

int esb_detect_stride(const struct esb_detect *d)
{
	return d ? d->slice_stride : 1;
}

void esb_detect_reset(struct esb_detect *d)
{
	if (!d)
		return;
	for (int ch = 0; ch < ESB_NCHAN; ch++) {
		d->at[ch].open = 0;
		d->open_pos[ch] = -1;
	}
	if (d->had_wide) {
		memset(d->wide_prev, 0, sizeof(d->wide_prev));
		d->had_wide = 0;
	}
	d->n_open = 0;
}

void esb_detect_set_lo(struct esb_detect *d, double lo_hz, int ch_min, int ch_max, int ch_strict)
{
	if (!d || lo_hz <= 0.0)
		return;
	esb_detect_reset(d);
	d->primed = 0;
	d->dc_i = 0.0f;
	d->dc_q = 0.0f;
	d->dc1_i = 0.0f;
	d->dc1_q = 0.0f;
	setup_channel_bins(d, lo_hz, ch_min, ch_max, ch_strict);
	d->cur_focus_lo = ~0ull;
	d->cur_focus_hi = ~0ull;
}

void esb_detect_set_focus(struct esb_detect *d, uint64_t lo, uint64_t hi)
{
	if (!d)
		return;
	atomic_store_explicit(&d->focus_lo, lo, memory_order_relaxed);
	atomic_store_explicit(&d->focus_hi, hi, memory_order_release);
}

void esb_detect_set_tracked(struct esb_detect *d, uint64_t lo, uint64_t hi)
{
	if (!d)
		return;
	atomic_store_explicit(&d->tracked_lo, lo, memory_order_relaxed);
	atomic_store_explicit(&d->tracked_hi, hi, memory_order_release);
}

void esb_detect_set_open_db(struct esb_detect *d, float open_db)
{
	if (!d || open_db < 1.0f || open_db > 40.0f)
		return;
	atomic_store_explicit(&d->req_open_db, open_db, memory_order_release);
}

static inline int focus_bit(uint64_t lo, uint64_t hi, int ch)
{
	return ch < 64 ? (int)((lo >> ch) & 1ull) : (int)((hi >> (ch - 64)) & 1ull);
}

static inline int is_tracked_ch(const struct esb_detect *d, int ch)
{
	return focus_bit(d->cur_tracked_lo, d->cur_tracked_hi, ch) ||
	       (d->focused && focus_bit(d->cur_focus_lo, d->cur_focus_hi, ch));
}

static inline float ch_bin_peak(const struct esb_detect *d, const float *p, int ch)
{
	if (ch < 0 || ch >= ESB_NCHAN)
		return 0.0f;
	int lo = d->bin_lo[ch];

	if (lo < 1 || lo + 1 >= d->n - 1)
		return 0.0f;
	return d->bin_w0[ch] * p[lo] + d->bin_w1[ch] * p[lo + 1];
}

/* Local quiet-neighbor OS-CFAR floor-lift ratio around channel `ch`:
 * averages 8 adjacent 2-bin pairs spanning +-3.1..+-7.5 MHz (safely outside ch's mainlobe)
 * and takes the calibrated trimmed mean of the lowest half (4 pairs = 8 bins = 16-DoF
 * single-RX / 32-DoF dual-RX), remaining immune to an entire jammed side while giving a
 * tight variance-reduced floor estimate that rejects whole-band broadband lift cleanly. */
static float local_cfar_lift(const struct esb_detect *d, const float *p, int ch)
{
	static const int offs[8] = { -12, -10, -8, -6, 5, 7, 9, 11 };
	const int c = d->centre[ch];
	const int n = d->n;
	float loc[8];
	int k = 0;

	for (int i = 0; i < 8; i++) {
		int b = c + offs[i];

		if (b < 1 || b + 1 >= n - 1)
			continue;
		float v = 0.5f * (p[b] * d->inv_quarter[b] + p[b + 1] * d->inv_quarter[b + 1]);
		int j = k++;

		for (; j > 0 && loc[j - 1] > v; j--)
			loc[j] = loc[j - 1];
		loc[j] = v;
	}
	if (k < 4)
		return 1.0f;
	int m = k >> 1;
	float sum = 0.0f;

	for (int i = 0; i < m; i++)
		sum += loc[i];
	/* Calibrate lowest-half pair mean to unit median under unlifted AWGN
	 * (quarter_fac / 0.499 single-RX, quarter_fac / 0.638 dual-RX). */
	float cal = d->dual_rx ? (d->quarter_fac / 0.638f) : (d->quarter_fac / 0.499f);
	float est = (sum / (float)m) * cal;

	return est < 1.0f ? 1.0f : est;
}

/* Detect an independent weak narrowband signal at +-2 MHz from a strong carrier whose
 * +-1 MHz Blackman-Harris mainlobe shoulder (`ch - dir`) exceeds `pk` at `ch`.
 * Uses the outer bin `c + dir` (>= 2.5 MHz from the strong carrier, past the 4-term BH
 * first null) and outer-channel mainlobe presence (`ch + dir`) to distinguish a genuine
 * narrowband transmitter from a steep monotonic 2M/1M/CW blocker skirt. */
static int skirt_bypass_adj2(const struct esb_detect *d, const float *p, int ch,
			     float pk, int tracked, int is_open)
{
	const int c = d->centre[ch];
	const int n = d->n;
	const float qf = d->quarter_fac;
	const float c_thr = is_open ? d->keep : d->cfg.open_db;
	const float out_pk_fac = tracked ? 0.05f : 0.08f;

	for (int dir = -1; dir <= 1; dir += 2) {
		int in_ch = ch - dir;
		int src_ch = ch - 2 * dir;
		int out_ch = ch + dir;
		int b_out = c + dir;

		if (src_ch < 0 || src_ch >= ESB_NCHAN || out_ch < 0 || out_ch >= ESB_NCHAN)
			continue;
		if (b_out < 1 || b_out >= n - 1)
			continue;
		if (d->at[in_ch].open)
			continue;
		float pk_src = ch_bin_peak(d, p, src_ch);
		float pk_in = ch_bin_peak(d, p, in_ch);
		float pk_out = ch_bin_peak(d, p, out_ch);

		/* Only bypass when `in_ch` is strictly a descending shoulder of `src_ch`. */
		if (!(pk_src > pk_in && pk_in > pk))
			continue;
		if (is_open) {
			if (pk_out > 6.0f * pk)
				continue;
		} else {
			if (pk <= pk_out || (d->at[out_ch].open && pk <= 6.0f * pk_out))
				continue;
		}
		float p_c = p[c];
		float p_out = p[b_out];
		float r_c = p_c * d->inv_quarter[c] * qf;
		float r_out = p_out * d->inv_quarter[b_out] * qf;

		if (r_c >= c_thr && r_out >= d->keep && p_out >= 0.04f * p_c &&
		    pk_out >= out_pk_fac * pk)
			return 1;
	}
	return 0;
}

static void sync_focus(struct esb_detect *d)
{
	float req_odb = atomic_exchange_explicit(&d->req_open_db, 0.0f, memory_order_acq_rel);

	if (req_odb >= 1.0f) {
		d->cfg.open_db = powf(10.0f, req_odb / 10.0f);
		d->keep = powf(10.0f, (req_odb - KEEP_DB) / 10.0f);
		if (d->keep < KEEP_MIN)
			d->keep = KEEP_MIN;
		if (d->keep > d->cfg.open_db)
			d->keep = d->cfg.open_db;
		refresh_ch_qsum(d);
	}
	d->cur_tracked_hi = atomic_load_explicit(&d->tracked_hi, memory_order_acquire);
	d->cur_tracked_lo = atomic_load_explicit(&d->tracked_lo, memory_order_relaxed);
	uint64_t hi = atomic_load_explicit(&d->focus_hi, memory_order_acquire);
	uint64_t lo = atomic_load_explicit(&d->focus_lo, memory_order_relaxed);

	if (lo == d->cur_focus_lo && hi == d->cur_focus_hi)
		return;
	d->cur_focus_lo = lo;
	d->cur_focus_hi = hi;
	if (lo == 0 && hi == 0) {
		memcpy(d->scan_ch, d->usable_ch, (size_t)d->n_usable * sizeof(d->scan_ch[0]));
		d->n_scan = d->n_usable;
		d->focused = 0;
		return;
	}
	int ns = 0;

	for (int ui = 0; ui < d->n_usable; ui++) {
		int ch = d->usable_ch[ui];

		if (focus_bit(lo, hi, ch))
			d->scan_ch[ns++] = ch;
	}
	if (ns == 0) {
		memcpy(d->scan_ch, d->usable_ch, (size_t)d->n_usable * sizeof(d->scan_ch[0]));
		d->n_scan = d->n_usable;
		d->focused = 0;
		return;
	}
	d->n_scan = ns;
	d->focused = 1;
	for (int oi = d->n_open - 1; oi >= 0; oi--) {
		int ch = d->open_ch[oi];

		if (!focus_bit(lo, hi, ch)) {
			d->at[ch].open = 0;
			open_remove(d, ch);
		}
	}
}

void esb_detect_dc(const struct esb_detect *d, float *i, float *q)
{
	*i = d->dc_i;
	*q = d->dc_q;
}

void esb_detect_dc2(const struct esb_detect *d, float *i0, float *q0, float *i1, float *q1)
{
	*i0 = d->dc_i;
	*q0 = d->dc_q;
	*i1 = d->dc1_i;
	*q1 = d->dc1_q;
}

int esb_detect_take_peak(struct esb_detect *d)
{
	return atomic_exchange_explicit(&d->peak, 0, memory_order_relaxed);
}

int esb_detect_take_clips(struct esb_detect *d)
{
	return atomic_exchange_explicit(&d->clip_looks, 0, memory_order_relaxed);
}

int esb_detect_take_oob_clips(struct esb_detect *d)
{
	return atomic_exchange_explicit(&d->oob_clip_looks, 0, memory_order_relaxed);
}

int esb_detect_take_hots(struct esb_detect *d)
{
	return atomic_exchange_explicit(&d->hot_looks, 0, memory_order_relaxed);
}

void esb_detect_take_chain_metrics(struct esb_detect *d, int chain, int *peak, int *clips, int *hots)
{
	int pk = 0, cl = 0, ht = 0;

	if (d && (chain == 0 || chain == 1)) {
		pk = atomic_exchange_explicit(&d->peak_ch[chain], 0, memory_order_relaxed);
		cl = atomic_exchange_explicit(&d->clip_looks_ch[chain], 0, memory_order_relaxed);
		ht = atomic_exchange_explicit(&d->hot_looks_ch[chain], 0, memory_order_relaxed);
	}
	if (peak)
		*peak = pk;
	if (clips)
		*clips = cl;
	if (hots)
		*hots = ht;
}

uint64_t esb_detect_images(const struct esb_detect *d)
{
	return atomic_load_explicit(&d->images, memory_order_relaxed);
}

float esb_detect_floor(const struct esb_detect *d, int ch)
{
	if (ch < 0 || ch >= ESB_NCHAN || !d->usable[ch])
		return 0.0f;
	return atomic_load_explicit(&d->ch_floor[ch], memory_order_relaxed);
}

static void close_burst(struct esb_detect *d, int ch)
{
	struct esb_open *o = &d->at[ch];
	struct esb_burst b;

	o->open = 0;
	open_remove(d, ch);
	/* Require >= 2 active looks (or 1 strong look) so single-look noise spikes drop. */
	if (o->n_active < 2 && !o->strong)
		return;
	if (d->dual_rx) {
		double tot_own = o->own + o->own1;
		double tot_mir = o->mirror + o->mirror1;
		double dom_own = o->mirror >= o->mirror1 ? o->own : o->own1;
		double dom_mir = o->mirror >= o->mirror1 ? o->mirror : o->mirror1;
		double dom_dr = o->mirror >= o->mirror1 ? o->dot_re : o->dot1_re;
		double dom_di = o->mirror >= o->mirror1 ? o->dot_im : o->dot1_im;

		if (tot_mir > IMAGE_OVER * tot_own &&
		    dom_dr * dom_dr + dom_di * dom_di > IMAGE_COHERENCE2 * dom_mir * dom_own) {
			atomic_fetch_add_explicit(&d->images, 1, memory_order_relaxed);
			return;
		}
	} else if (o->mirror > IMAGE_OVER * o->own &&
		   o->dot_re * o->dot_re + o->dot_im * o->dot_im > IMAGE_COHERENCE2 * o->mirror * o->own) {
		atomic_fetch_add_explicit(&d->images, 1, memory_order_relaxed);
		return;
	}
	b.channel = ch;
	/* Pad 1 look before and 1 look after the last active look (plus DDC_PAD_US in pipeline). */
	b.first = (int64_t)(o->first > 0 ? o->first - 1 : 0) * d->look_samples;
	b.last = (int64_t)(o->last + 1) * d->look_samples;
	b.lo_hz = d->cfg.lo_hz;
	double denom = (double)(o->n_active > 0 ? o->n_active : 1);

	b.power = (float)(o->power / denom) * d->scale;
	b.floor = esb_detect_floor(d, ch);
	b.p0 = d->dual_rx ? (float)(o->sum_p0 / denom) * d->scale : b.power;
	b.p1 = d->dual_rx ? (float)(o->sum_p1 / denom) * d->scale : 0.0f;
	b.min_p0 = d->dual_rx ? o->min_p0 * d->scale : b.power;
	b.min_p1 = d->dual_rx ? o->min_p1 * d->scale : 0.0f;
	d->cb(d->ctx, &b);
}

static void look(struct esb_detect *d, uint64_t idx, const uint32_t *words)
{
	float re[N_MAX], im[N_MAX], re1[N_MAX], im1[N_MAX], p[N_MAX];
	float sum_i = 0.0f, sum_q = 0.0f, sum1_i = 0.0f, sum1_q = 0.0f;
	float top = 0.0f, top0 = 0.0f, top1 = 0.0f;
	const int n = d->n, half = n >> 1;
	const float dc_i = d->dc_i, dc_q = d->dc_q;

	if (d->dual_rx) {
		const float dc1_i = d->dc1_i, dc1_q = d->dc1_q;
#if defined(__ARM_NEON)
		float wr0[N_MAX], wi0[N_MAX], wr1[N_MAX], wi1[N_MAX];
		float32x4_t v_dc0i = vdupq_n_f32(dc_i), v_dc0q = vdupq_n_f32(dc_q);
		float32x4_t v_dc1i = vdupq_n_f32(dc1_i), v_dc1q = vdupq_n_f32(dc1_q);
		int32x4_t v_s0i = vdupq_n_s32(0), v_s0q = vdupq_n_s32(0);
		int32x4_t v_s1i = vdupq_n_s32(0), v_s1q = vdupq_n_s32(0);
		int16x8_t v_top0 = vdupq_n_s16(0), v_top1 = vdupq_n_s16(0);

		for (int i = 0; i < n; i += 8) {
			const uint64_t *bp = (const uint64_t *)(const void *)(words + 2 * i);
			uint64x2x2_t b0 = vld2q_u64(bp);
			uint64x2x2_t b1 = vld2q_u64(bp + 4);
			int16x8x2_t raw0 = vuzpq_s16(vreinterpretq_s16_u64(b0.val[0]),
						     vreinterpretq_s16_u64(b1.val[0]));
			int16x8x2_t raw1 = vuzpq_s16(vreinterpretq_s16_u64(b0.val[1]),
						     vreinterpretq_s16_u64(b1.val[1]));
			int16x8_t q0_16 = vshrq_n_s16(vshlq_n_s16(raw0.val[0], 2), 2);
			int16x8_t i0_16 = vshrq_n_s16(vshlq_n_s16(raw0.val[1], 2), 2);
			int16x8_t q1_16 = vshrq_n_s16(vshlq_n_s16(raw1.val[0], 2), 2);
			int16x8_t i1_16 = vshrq_n_s16(vshlq_n_s16(raw1.val[1], 2), 2);

			v_top0 = vmaxq_s16(v_top0, vmaxq_s16(vabsq_s16(i0_16), vabsq_s16(q0_16)));
			v_top1 = vmaxq_s16(v_top1, vmaxq_s16(vabsq_s16(i1_16), vabsq_s16(q1_16)));
			v_s0i = vpadalq_s16(v_s0i, i0_16);
			v_s0q = vpadalq_s16(v_s0q, q0_16);
			v_s1i = vpadalq_s16(v_s1i, i1_16);
			v_s1q = vpadalq_s16(v_s1q, q1_16);

			float32x4_t w0 = vld1q_f32(d->window + i);
			float32x4_t w1 = vld1q_f32(d->window + i + 4);

			vst1q_f32(wr0 + i, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(i0_16))), v_dc0i), w0));
			vst1q_f32(wi0 + i, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(q0_16))), v_dc0q), w0));
			vst1q_f32(wr0 + i + 4, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(i0_16))), v_dc0i), w1));
			vst1q_f32(wi0 + i + 4, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(q0_16))), v_dc0q), w1));

			vst1q_f32(wr1 + i, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(i1_16))), v_dc1i), w0));
			vst1q_f32(wi1 + i, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(q1_16))), v_dc1q), w0));
			vst1q_f32(wr1 + i + 4, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(i1_16))), v_dc1i), w1));
			vst1q_f32(wi1 + i + 4, vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(q1_16))), v_dc1q), w1));
		}
		sum_i = (float)vaddvq_s32(v_s0i);
		sum_q = (float)vaddvq_s32(v_s0q);
		sum1_i = (float)vaddvq_s32(v_s1i);
		sum1_q = (float)vaddvq_s32(v_s1q);
		top0 = (float)vmaxvq_s16(v_top0);
		top1 = (float)vmaxvq_s16(v_top1);
		top = top0 > top1 ? top0 : top1;
		for (int i = 0; i < n; i++) {
			unsigned int r = d->bitrev[i];

			re[r] = wr0[i];
			im[r] = wi0[i];
			re1[r] = wr1[i];
			im1[r] = wi1[i];
		}
#else
		for (int i = 0; i < n; i += 2) {
			const uint32_t *beat = words + 2 * i;

			for (int k = 0; k < 2; k++) {
				uint32_t w0 = beat[k], w1 = beat[2 + k];
				float v0i = (float)((int32_t)(w0 << 2) >> 18);
				float v0q = (float)((int32_t)(w0 << 18) >> 18);
				float v1i = (float)((int32_t)(w1 << 2) >> 18);
				float v1q = (float)((int32_t)(w1 << 18) >> 18);
				float a0i = fabsf(v0i), a0q = fabsf(v0q);
				float a1i = fabsf(v1i), a1q = fabsf(v1q);

				sum_i += v0i;
				sum_q += v0q;
				sum1_i += v1i;
				sum1_q += v1q;
				if (a0i > top0) top0 = a0i;
				if (a0q > top0) top0 = a0q;
				if (a1i > top1) top1 = a1i;
				if (a1q > top1) top1 = a1q;
				int r = d->bitrev[i + k];
				float win = d->window[i + k];

				re[r] = (v0i - dc_i) * win;
				im[r] = (v0q - dc_q) * win;
				re1[r] = (v1i - dc1_i) * win;
				im1[r] = (v1q - dc1_q) * win;
			}
		}
		top = top0 > top1 ? top0 : top1;
#endif
	} else {
#if defined(__ARM_NEON)
		float wr_tmp[N_MAX], wi_tmp[N_MAX];
		float32x4_t v_dci = vdupq_n_f32(dc_i);
		float32x4_t v_dcq = vdupq_n_f32(dc_q);
		int32x4_t v_si = vdupq_n_s32(0), v_sq = vdupq_n_s32(0);
		int16x8_t v_top = vdupq_n_s16(0);

		for (int i = 0; i < n; i += 8) {
			int16x8x2_t raw = vld2q_s16((const int16_t *)(const void *)(words + i));
			int16x8_t q16 = vshrq_n_s16(vshlq_n_s16(raw.val[0], 2), 2);
			int16x8_t i16 = vshrq_n_s16(vshlq_n_s16(raw.val[1], 2), 2);

			v_top = vmaxq_s16(v_top, vmaxq_s16(vabsq_s16(i16), vabsq_s16(q16)));
			v_si = vpadalq_s16(v_si, i16);
			v_sq = vpadalq_s16(v_sq, q16);

			float32x4_t w0 = vld1q_f32(d->window + i);
			float32x4_t w1 = vld1q_f32(d->window + i + 4);
			float32x4_t i0 = vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(i16))), v_dci), w0);
			float32x4_t q0 = vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(q16))), v_dcq), w0);
			float32x4_t i1 = vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(i16))), v_dci), w1);
			float32x4_t q1 = vmulq_f32(vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(q16))), v_dcq), w1);

			vst1q_f32(wr_tmp + i, i0);
			vst1q_f32(wi_tmp + i, q0);
			vst1q_f32(wr_tmp + i + 4, i1);
			vst1q_f32(wi_tmp + i + 4, q1);
		}
		sum_i = (float)vaddvq_s32(v_si);
		sum_q = (float)vaddvq_s32(v_sq);
		top = (float)vmaxvq_s16(v_top);
		for (int i = 0; i < n; i++) {
			unsigned int r = d->bitrev[i];

			re[r] = wr_tmp[i];
			im[r] = wi_tmp[i];
		}
#else
		for (int i = 0; i < n; i++) {
			uint32_t w = words[i];
			float vi = (float)((int32_t)(w << 2) >> 18);
			float vq = (float)((int32_t)(w << 18) >> 18);
			float ai = fabsf(vi), aq = fabsf(vq);

			sum_i += vi;
			sum_q += vq;
			if (ai > top)
				top = ai;
			if (aq > top)
				top = aq;
			int r = d->bitrev[i];
			float win = d->window[i];

			re[r] = (vi - dc_i) * win;
			im[r] = (vq - dc_q) * win;
		}
#endif
	}
	if (!d->dual_rx)
		top0 = top;
	if ((int)top > atomic_load_explicit(&d->peak, memory_order_relaxed))
		atomic_store_explicit(&d->peak, (int)top, memory_order_relaxed);
	if (top >= CLIP_LEVEL)
		atomic_fetch_add_explicit(&d->clip_looks, 1, memory_order_relaxed);
	if (top >= HOT_LEVEL)
		atomic_fetch_add_explicit(&d->hot_looks, 1, memory_order_relaxed);
	if ((int)top0 > atomic_load_explicit(&d->peak_ch[0], memory_order_relaxed))
		atomic_store_explicit(&d->peak_ch[0], (int)top0, memory_order_relaxed);
	if (top0 >= CLIP_LEVEL)
		atomic_fetch_add_explicit(&d->clip_looks_ch[0], 1, memory_order_relaxed);
	if (top0 >= HOT_LEVEL)
		atomic_fetch_add_explicit(&d->hot_looks_ch[0], 1, memory_order_relaxed);
	if (d->dual_rx) {
		if ((int)top1 > atomic_load_explicit(&d->peak_ch[1], memory_order_relaxed))
			atomic_store_explicit(&d->peak_ch[1], (int)top1, memory_order_relaxed);
		if (top1 >= CLIP_LEVEL)
			atomic_fetch_add_explicit(&d->clip_looks_ch[1], 1, memory_order_relaxed);
		if (top1 >= HOT_LEVEL)
			atomic_fetch_add_explicit(&d->hot_looks_ch[1], 1, memory_order_relaxed);
	}
	{
		float alpha = d->primed ? (d->primed < PRIME_LOOKS ? 1.0f / 16.0f : 1.0f / 256.0f) : 1.0f;

		d->dc_i += (sum_i / (float)n - d->dc_i) * alpha;
		d->dc_q += (sum_q / (float)n - d->dc_q) * alpha;
		if (d->dual_rx) {
			d->dc1_i += (sum1_i / (float)n - d->dc1_i) * alpha;
			d->dc1_q += (sum1_q / (float)n - d->dc1_q) * alpha;
		}
	}
	if (d->dual_rx) {
		fast_fft_dual(d, re, im, re1, im1);
#if defined(__ARM_NEON)
		const float32x4_t v_half = vdupq_n_f32(0.5f);

		for (int b = 0; b < half; b += 4) {
			float32x4_t r0 = vld1q_f32(re + b + half), i0 = vld1q_f32(im + b + half);
			float32x4_t r1 = vld1q_f32(re + b), i1 = vld1q_f32(im + b);
			float32x4_t a0 = vld1q_f32(re1 + b + half), b0 = vld1q_f32(im1 + b + half);
			float32x4_t a1 = vld1q_f32(re1 + b), b1 = vld1q_f32(im1 + b);
			float32x4_t p0 = vmlaq_f32(vmlaq_f32(vmlaq_f32(vmulq_f32(r0, r0), i0, i0), a0, a0), b0, b0);
			float32x4_t p1 = vmlaq_f32(vmlaq_f32(vmlaq_f32(vmulq_f32(r1, r1), i1, i1), a1, a1), b1, b1);

			vst1q_f32(p + b, vmulq_f32(p0, v_half));
			vst1q_f32(p + b + half, vmulq_f32(p1, v_half));
		}
#else
		for (int b = 0; b < half; b++) {
			float r0 = re[b + half], i0 = im[b + half];
			float r1 = re[b], i1 = im[b];
			float a0 = re1[b + half], b0 = im1[b + half];
			float a1 = re1[b], b1 = im1[b];

			p[b] = 0.5f * (r0 * r0 + i0 * i0 + a0 * a0 + b0 * b0);
			p[b + half] = 0.5f * (r1 * r1 + i1 * i1 + a1 * a1 + b1 * b1);
		}
#endif
	} else {
		fast_fft(d, re, im);
#if defined(__ARM_NEON)
		for (int b = 0; b < half; b += 4) {
			float32x4_t r0 = vld1q_f32(re + b + half);
			float32x4_t i0 = vld1q_f32(im + b + half);
			float32x4_t r1 = vld1q_f32(re + b);
			float32x4_t i1 = vld1q_f32(im + b);

			vst1q_f32(p + b, vmlaq_f32(vmulq_f32(r0, r0), i0, i0));
			vst1q_f32(p + b + half, vmlaq_f32(vmulq_f32(r1, r1), i1, i1));
		}
#else
		for (int b = 0; b < half; b++) {
			float r0 = re[b + half], i0 = im[b + half];
			float r1 = re[b], i1 = im[b];

			p[b] = r0 * r0 + i0 * i0;
			p[b + half] = r1 * r1 + i1 * i1;
		}
#endif
	}
	if (top >= CLIP_LEVEL) {
		float inband_sum = 0.0f, inband_max = 0.0f, total_sum = 0.0f;

		for (int b = 0; b < n; b++) {
			float pb = p[b];

			total_sum += pb;
			if (b >= d->esb_bin_lo && b <= d->esb_bin_hi) {
				inband_sum += pb;
				if (pb > inband_max)
					inband_max = pb;
			}
		}
		float inband_pwr = inband_sum * d->scale;
		float inband_max_pwr = inband_max * d->scale;
		float total_pwr = total_sum * d->scale;
		int inband_sat = (total_pwr > 0.0f && inband_pwr >= 0.50f * total_pwr &&
				  (inband_pwr >= 0.03f * FULL_SCALE_PWR_F ||
				   inband_max_pwr >= 0.06f * FULL_SCALE_PWR_F));

		if (!inband_sat)
			atomic_fetch_add_explicit(&d->oob_clip_looks, 1, memory_order_relaxed);
	}
	if (d->primed < PRIME_LOOKS) {
		for (int b = 0; b < n; b++)
			d->prime[d->primed][b] = p[b];
		if (++d->primed == PRIME_LOOKS) {
			for (int b = 0; b < n; b++) {
				float v[PRIME_LOOKS];

				for (int i = 0; i < PRIME_LOOKS; i++) {
					int j = i;

					for (; j > 0 && v[j - 1] > d->prime[i][b]; j--)
						v[j] = v[j - 1];
					v[j] = d->prime[i][b];
				}
				d->quarter[b] = v[PRIME_LOOKS / 4] + 1e-3f;
			}
			refresh_ch_qsum(d);
			publish_floors(d);
		}
		return;
	}

	sync_focus(d);
	const int do_floor = ((idx & 3u) == 0);
	int active_list[ESB_NCHAN];
	float active_sig[ESB_NCHAN], active_ratio[ESB_NCHAN], active_peak[ESB_NCHAN];
	uint8_t active_solid[ESB_NCHAN];
	int n_active = 0;

	for (int ui = 0; ui < d->n_scan; ui++) {
		int ch = d->scan_ch[ui];
		int c = d->centre[ch];
		float s = p[c - 1] + p[c] + p[c + 1];
		int is_solid = s > d->ch_open_thr[ch];

		if (is_solid || (d->at[ch].open && s > d->ch_keep_thr[ch])) {
			int lo = d->bin_lo[ch];

			active_list[n_active] = ch;
			active_sig[n_active] = s;
			active_ratio[n_active] = s * d->ch_inv_floor[ch];
			active_peak[n_active] = d->bin_w0[ch] * p[lo] + d->bin_w1[ch] * p[lo + 1];
			active_solid[n_active] = (uint8_t)is_solid;
			n_active++;
		}
	}

	if (n_active >= 3) {
		/* Compensate instantaneous broadband floor lift (reciprocal mixing / TX phase noise /
		 * ADC quantization noise) using per-channel local quiet-neighbor OS-CFAR gated by
		 * the whole-band lower quartile (4th of 16 strided bins). Using min(global, local)
		 * rejects true whole-band floor lifts while preventing localized interferers or
		 * wideband Wi-Fi from penalizing weak ESB bursts in quiet spectral regions. */
		float sr[16];
		int step = n >> 4;

		for (int k = 0; k < 16; k++) {
			int b = (step >> 1) + k * step;
			float v = p[b] * d->inv_quarter[b];
			int j = k;

			for (; j > 0 && sr[j - 1] > v; j--)
				sr[j] = sr[j - 1];
			sr[j] = v;
		}
		float lift = sr[4];

		if (lift > 1.5f) {
			int keep_n = 0;

			for (int ai = 0; ai < n_active; ai++) {
				int ch = active_list[ai];
				float loc_lift = local_cfar_lift(d, p, ch);
				float eff_lift = loc_lift < lift ? loc_lift : lift;
				float adj_r = eff_lift > 1.5f ? (active_ratio[ai] / eff_lift) : active_ratio[ai];
				int is_sol = adj_r > d->cfg.open_db;

				if (is_sol || (d->at[ch].open && adj_r > d->keep)) {
					active_list[keep_n] = ch;
					active_sig[keep_n] = active_sig[ai];
					active_ratio[keep_n] = adj_r;
					active_peak[keep_n] = active_peak[ai];
					active_solid[keep_n] = (uint8_t)is_sol;
					keep_n++;
				}
			}
			n_active = keep_n;
		}
	}

	uint8_t busy[N_MAX];
	int any_busy = 0, any_wide = 0;

	if (n_active > 0) {
		float *sig = d->sc_sig, *ratio = d->sc_ratio, *peak = d->sc_peak;
		uint8_t *solid = d->sc_solid, *suppressed = d->sc_suppressed, *wide_now = d->sc_wide_now;

		if (do_floor)
			memset(busy, 0, (size_t)n);
		for (int ai = 0; ai < n_active; ai++) {
			int ch = active_list[ai];

			sig[ch] = active_sig[ai];
			ratio[ch] = active_ratio[ai];
			peak[ch] = active_peak[ai];
			solid[ch] = active_solid[ai];
		}

		/* Reject broadband interferers:
		 * - Unfocused (all 126 channels): full contiguous-run wideband Wi-Fi detector.
		 * - Focused (tracked hop subset): lightweight 6-neighbor probe (+-2/4/6 MHz) per active
		 *   channel so 20/40 MHz Wi-Fi frames overlapping tracked channels are still rejected. */
		if (d->focused) {
			static const int probe_off[6] = { -6, -4, -2, 2, 4, 6 };

			for (int ai = 0; ai < n_active; ai++) {
				int ch = active_list[ai];
				float nr[6];
				int n_hot = 0, n_chk = 0;

				for (int k = 0; k < 6; k++) {
					int nb = ch + probe_off[k];

					if (nb < 0 || nb >= ESB_NCHAN || !d->usable[nb])
						continue;
					int nc = d->centre[nb];
					float ns = p[nc - 1] + p[nc] + p[nc + 1];
					float r_nb = ns * d->ch_inv_floor[nb];

					if (r_nb > d->keep)
						n_hot++;
					int j = n_chk++;

					for (; j > 0 && nr[j - 1] > r_nb; j--)
						nr[j] = nr[j - 1];
					nr[j] = r_nb;
				}
				if (n_chk >= 5 && n_hot >= 5) {
					float med = nr[n_chk / 2];
					float keep_ratio = (d->at[ch].open && d->at[ch].n_active >= 4)
								   ? WIDE_OPEN_RATIO
								   : WIDE_SPIKE_RATIO;

					if (do_floor) {
						for (int b = d->centre[ch] - HALF_BINS; b <= d->centre[ch] + HALF_BINS; b++)
							busy[b] = 1;
						any_busy = 1;
					}
					if (ratio[ch] <= keep_ratio * med) {
						suppressed[ch] = 1;
						wide_now[ch] = 1;
						any_wide = 1;
						if (d->at[ch].open && d->at[ch].n_active <= 1) {
							d->at[ch].open = 0;
							open_remove(d, ch);
						}
					}
				}
			}
		} else for (int rs = 0; rs < n_active; ) {
			int re_idx = rs;

			while (re_idx + 1 < n_active && active_list[re_idx + 1] - active_list[re_idx] <= 3)
				re_idx++;
			int count = re_idx - rs + 1;
			int span = active_list[re_idx] - active_list[rs] + 1;
			int is_wide = (count >= WIDE_MIN_COUNT && span >= WIDE_MIN_SPAN);

			if (!is_wide && count >= WIDE_FLAT_MIN && span >= WIDE_FLAT_MIN + 1) {
				float max_r = 0.0f;
				int flat = 0;

				for (int k = 0; k < count; k++) {
					float v = ratio[active_list[rs + k]];

					if (v > max_r)
						max_r = v;
				}
				for (int k = 0; k < count; k++) {
					if (ratio[active_list[rs + k]] >= 0.10f * max_r)
						flat++;
				}
				if (flat >= WIDE_FLAT_MIN)
					is_wide = 1;
			}

			if (is_wide) {
				float rv[ESB_NCHAN];

				for (int k = 0; k < count; k++) {
					float val = ratio[active_list[rs + k]];
					int j = k;

					for (; j > 0 && rv[j - 1] > val; j--)
						rv[j] = rv[j - 1];
					rv[j] = val;
				}
				float med = rv[count / 2];
				int lo_edge = active_list[rs] > 0 ? active_list[rs] - 1 : 0;
				int hi_edge = active_list[re_idx] + 1 < ESB_NCHAN ? active_list[re_idx] + 1 : ESB_NCHAN - 1;

				for (int ch = lo_edge; ch <= hi_edge; ch++) {
					if (do_floor && d->usable[ch]) {
						for (int b = d->centre[ch] - HALF_BINS; b <= d->centre[ch] + HALF_BINS; b++)
							busy[b] = 1;
						any_busy = 1;
					}
					float keep_ratio = (d->at[ch].open && d->at[ch].n_active >= 4)
								   ? WIDE_OPEN_RATIO
								   : WIDE_SPIKE_RATIO;

					if (ratio[ch] <= keep_ratio * med) {
						suppressed[ch] = 1;
						wide_now[ch] = 1;
						any_wide = 1;
						/* Cancel 1-look leading-edge openings from the Wi-Fi frame's start. */
						if (d->at[ch].open && d->at[ch].n_active <= 1) {
							d->at[ch].open = 0;
							open_remove(d, ch);
						}
					}
				}
			}
			rs = re_idx + 1;
		}

		/* Suppress trailing-edge ghosts on channels that were inside a wideband Wi-Fi run 1 look ago. */
		if (d->had_wide) {
			for (int ai = 0; ai < n_active; ai++) {
				int ch = active_list[ai];

				if (!suppressed[ch] && d->wide_prev[ch] && !d->at[ch].open)
					suppressed[ch] = 1;
			}
		}

		/* Suppress monotonic +-1 MHz shoulders around narrowband peaks while preserving weak
		 * independent ESB bursts at +-2..+-4 MHz from strong transmitters (eliminating the
		 * old 9 MHz static skirt_thr blind swath; 4-term Blackman-Harris sidelobes are already
		 * <= -92 dB past +-2.5 MHz). At +-2 MHz, skirt_bypass_adj2() verifies clean outer-bin
		 * signal energy past the strong carrier's mainlobe null so genuine weak transmitters
		 * open cleanly while steep monotonic 2M/1M/CW skirts remain suppressed. */
		for (int ai = 0; ai < n_active; ai++) {
			int ch = active_list[ai];

			if (suppressed[ch])
				continue;
			float pk = peak[ch];
			float pkl = 0.0f, pkr = 0.0f;

			if (ch > 0) {
				if (peak[ch - 1] > 0.0f) {
					pkl = peak[ch - 1];
				} else if (d->focused && d->usable[ch - 1]) {
					int lo = d->bin_lo[ch - 1];

					pkl = d->bin_w0[ch - 1] * p[lo] + d->bin_w1[ch - 1] * p[lo + 1];
				}
			}
			if (ch + 1 < ESB_NCHAN) {
				if (peak[ch + 1] > 0.0f) {
					pkr = peak[ch + 1];
				} else if (d->focused && d->usable[ch + 1]) {
					int lo = d->bin_lo[ch + 1];

					pkr = d->bin_w0[ch + 1] * p[lo] + d->bin_w1[ch + 1] * p[lo + 1];
				}
			}

			int tracked = is_tracked_ch(d, ch);

			/* Use 6x (+7.8 dB) +-1 MHz open-channel hysteresis so a 2 Mbps transmitter with
			 * +-170 kHz CFO (e.g. ch 94) stays locked on its true channel instead of chattering
			 * and opening duplicate ghost bursts on +-1 MHz (ch 95). */
			if (d->at[ch].open) {
				if ((pkl > 6.0f * pk || pkr > 6.0f * pk) &&
				    !skirt_bypass_adj2(d, p, ch, pk, tracked, 1)) {
					suppressed[ch] = 1;
					continue;
				}
			} else {
				int adj_open = (ch > 0 && d->at[ch - 1].open && pk <= 6.0f * pkl) ||
					       (ch + 1 < ESB_NCHAN && d->at[ch + 1].open && pk <= 6.0f * pkr);

				if ((adj_open || pkl > pk || pkr >= pk) &&
				    !skirt_bypass_adj2(d, p, ch, pk, tracked, 0)) {
					suppressed[ch] = 1;
					continue;
				}
			}
		}
		for (int ai = 0; ai < n_active; ai++)
			if (suppressed[active_list[ai]])
				ratio[active_list[ai]] = 0.0f;

		for (int ai = 0; ai < n_active; ai++) {
			int best = active_list[ai];

			if (ratio[best] <= 0.0f)
				continue;
			struct esb_open *o = &d->at[best];

			if (!o->open) {
				if (!solid[best])
					continue;
				*o = (struct esb_open){ .open = 1, .first = idx };
				open_add(d, best);
			}
			o->last = idx;
			if (!solid[best])
				continue;
			o->n_active++;
			o->strong |= ratio[best] > d->cfg.strong_db;
			o->power += sig[best];
			if (do_floor) {
				any_busy = 1;
				/* Protect +-2 bins (+-1.25 MHz) around strong (>+20 dB) carriers so their
				 * mainlobe shoulders cannot inflate the noise floor of +-2 MHz neighbor channels. */
				if (ratio[best] > 100.0f) {
					int b_lo = d->centre[best] - 2;
					int b_hi = d->centre[best] + 2;

					if (b_lo < 0)
						b_lo = 0;
					if (b_hi >= n)
						b_hi = n - 1;
					for (int b = b_lo; b <= b_hi; b++)
						busy[b] = 1;
				}
			}
			float p0_ch = 0.0f, p1_ch = 0.0f;

			for (int b = d->centre[best] - HALF_BINS; b <= d->centre[best] + HALF_BINS; b++) {
				int m = n - b;
				int kb = (b + half) & (n - 1);

				if (do_floor)
					busy[b] = 1;
				if (d->dual_rx) {
					float p0b = re[kb] * re[kb] + im[kb] * im[kb];
					float p1b = re1[kb] * re1[kb] + im1[kb] * im1[kb];

					p0_ch += p0b;
					p1_ch += p1b;
					if (m > 0 && m < n && m != b) {
						int km = (m + half) & (n - 1);
						float dr = re[kb] * re[km] - im[kb] * im[km];
						float di = re[kb] * im[km] + im[kb] * re[km];
						float p0m = re[km] * re[km] + im[km] * im[km];
						float p1m = re1[km] * re1[km] + im1[km] * im1[km];
						float dr1 = re1[kb] * re1[km] - im1[kb] * im1[km];
						float di1 = re1[kb] * im1[km] + im1[kb] * re1[km];

						o->own += p0b;
						o->mirror += p0m;
						o->dot_re += (double)dr;
						o->dot_im += (double)di;
						o->own1 += p1b;
						o->mirror1 += p1m;
						o->dot1_re += (double)dr1;
						o->dot1_im += (double)di1;
					}
				} else if (m > 0 && m < n && m != b) {
					int km = (m + half) & (n - 1);
					float dr = re[kb] * re[km] - im[kb] * im[km];
					float di = re[kb] * im[km] + im[kb] * re[km];

					o->own += p[b];
					o->mirror += p[m];
					o->dot_re += (double)dr;
					o->dot_im += (double)di;
				}
			}
			if (d->dual_rx) {
				o->sum_p0 += (double)p0_ch;
				o->sum_p1 += (double)p1_ch;
				if (o->n_active == 1) {
					o->min_p0 = p0_ch;
					o->min_p1 = p1_ch;
				} else {
					if (p0_ch < o->min_p0)
						o->min_p0 = p0_ch;
					if (p1_ch < o->min_p1)
						o->min_p1 = p1_ch;
				}
			}
		}

		if (any_wide) {
			memcpy(d->wide_prev, wide_now, sizeof(d->wide_prev));
			d->had_wide = 1;
			memset(suppressed, 0, sizeof(d->sc_suppressed));
			memset(wide_now, 0, sizeof(d->sc_wide_now));
		} else {
			if (d->had_wide) {
				memset(d->wide_prev, 0, sizeof(d->wide_prev));
				d->had_wide = 0;
			}
			for (int ai = 0; ai < n_active; ai++)
				suppressed[active_list[ai]] = 0;
		}
		for (int ai = 0; ai < n_active; ai++) {
			int ch = active_list[ai];

			ratio[ch] = 0.0f;
			peak[ch] = 0.0f;
			solid[ch] = 0;
		}
	} else if (d->had_wide) {
		memset(d->wide_prev, 0, sizeof(d->wide_prev));
		d->had_wide = 0;
	}

	if (d->n_open > 0) {
		for (int oi = d->n_open - 1; oi >= 0; oi--) {
			int ch = d->open_ch[oi];
			struct esb_open *o = &d->at[ch];

			if (idx - o->last >= QUIET_LOOKS) {
				close_burst(d, ch);
			} else if (idx - o->first >= (uint64_t)d->max_looks) {
				double denom = (double)(o->n_active > 0 ? o->n_active : 1);
				double avg_p = o->power / denom;
				double avg_p0 = o->sum_p0 / denom;
				double avg_p1 = o->sum_p1 / denom;
				float mp0 = o->min_p0, mp1 = o->min_p1;

				close_burst(d, ch);
				/* Immediately re-open with >= 180 us overlap (4 looks @ 51.2 us, 5 @ 38.4 us, 7 @ 25.6 us)
				 * so continuous back-to-back 32B packets straddling max_us are never cut. */
				uint64_t ov = (uint64_t)(d->look_samples >= 5000 ? 4 : 6);

				*o = (struct esb_open){
					.open = 1,
					.n_active = 1,
					.strong = 1,
					.first = idx > ov ? idx - ov : 0,
					.last = idx,
					.power = avg_p,
					.sum_p0 = avg_p0,
					.sum_p1 = avg_p1,
					.min_p0 = mp0,
					.min_p1 = mp1,
				};
				open_add(d, ch);
			}
		}
	}

	/* Update per-bin lower-quartile noise floor every 4th look (153.6 us @ 160M) using branchless NEON. */
	if (do_floor) {
		const float up_q = 1.0f + 0.25f * ETA, dn_q = 1.0f - 0.75f * ETA;
		const float up_b = 1.0f + 0.25f * (ETA / 16.0f), dn_b = 1.0f - 0.75f * (ETA / 16.0f);

		if (!any_busy) {
#if defined(__ARM_NEON)
			const float32x4_t v_up = vdupq_n_f32(up_q);
			const float32x4_t v_dn = vdupq_n_f32(dn_q);
			const float32x4_t v_min = vdupq_n_f32(1e-6f);

			for (int b = 0; b < n; b += 4) {
				float32x4_t qv = vld1q_f32(d->quarter + b);
				float32x4_t pv = vld1q_f32(p + b);
				float32x4_t fac = vbslq_f32(vcgtq_f32(pv, qv), v_up, v_dn);

				vst1q_f32(d->quarter + b, vmaxq_f32(vmulq_f32(qv, fac), v_min));
			}
#else
			for (int b = 0; b < n; b++) {
				float v = d->quarter[b] * (p[b] > d->quarter[b] ? up_q : dn_q);

				d->quarter[b] = v < 1e-6f ? 1e-6f : v;
			}
#endif
		} else {
#if defined(__ARM_NEON)
			const float32x4_t v_upq = vdupq_n_f32(up_q), v_dnq = vdupq_n_f32(dn_q);
			const float32x4_t v_upb = vdupq_n_f32(up_b), v_dnb = vdupq_n_f32(dn_b);
			const float32x4_t v_min = vdupq_n_f32(1e-6f);
			const uint32x4_t v_zero = vdupq_n_u32(0);

			for (int b = 0; b < n; b += 4) {
				uint32_t bm[4] = { busy[b], busy[b + 1], busy[b + 2], busy[b + 3] };
				uint32x4_t is_b = vcgtq_u32(vld1q_u32(bm), v_zero);
				float32x4_t qv = vld1q_f32(d->quarter + b);
				float32x4_t pv = vld1q_f32(p + b);
				uint32x4_t gt = vcgtq_f32(pv, qv);
				float32x4_t fq = vbslq_f32(gt, v_upq, v_dnq);
				float32x4_t fb = vbslq_f32(gt, v_upb, v_dnb);
				float32x4_t fac = vbslq_f32(is_b, fb, fq);

				vst1q_f32(d->quarter + b, vmaxq_f32(vmulq_f32(qv, fac), v_min));
			}
#else
			for (int b = 0; b < n; b++) {
				float fac = busy[b] ? (p[b] > d->quarter[b] ? up_b : dn_b)
						    : (p[b] > d->quarter[b] ? up_q : dn_q);
				float v = d->quarter[b] * fac;

				d->quarter[b] = v < 1e-6f ? 1e-6f : v;
			}
#endif
		}
		if ((idx & 15u) == 0)
			refresh_ch_qsum(d);
		if ((idx & 63u) == 0)
			publish_floors(d);
	}
}

void esb_detect_slice(struct esb_detect *d, uint64_t seq, const uint32_t *words)
{
	if (!words || (d->primed && seq != d->last_seq + (uint64_t)d->slice_stride && seq != d->last_seq + 1)) {
		for (int ch = 0; ch < ESB_NCHAN; ch++)
			if (d->at[ch].open)
				close_burst(d, ch);
		if (!words)
			return;
	}
	d->last_seq = seq;
	if (d->slice_stride > 1) {
		if ((seq % (uint64_t)d->slice_stride) != 0)
			return;
		look(d, seq / (uint64_t)d->slice_stride, words);
	} else {
		const int word_stride = d->look_samples * (d->dual_rx ? 2 : 1);

		for (int k = 0; k < d->looks; k++)
			look(d, seq * (uint64_t)d->looks + (uint64_t)k, words + k * word_stride);
	}
}
