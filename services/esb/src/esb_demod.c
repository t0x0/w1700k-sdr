// SPDX-License-Identifier: MIT
/* GFSK non-coherent quadrature discriminator, rate-matched 1M/250k pre-LPF, and
 * full-symbol Gaussian matched-filter slicer with click-aware soft LLRs (esb.h).
 *
 * Computes instantaneous frequency via fast arg(x[n] * conj(x[n-1])) ONCE per burst (4-lane
 * ARM64 NEON vectorized), estimates CFO via 2-means FSK rail midpoint clustering over active-
 * envelope samples [act_first, act_last], applies rate-matched complex Kaiser pre-LPF for
 * 1 Mbps (15-tap, fc=650 kHz) and 250 kbps (31-tap, fc=360 kHz) after CFO derotation, and
 * slices each candidate symbol rate using full-symbol Gaussian matched filtering + Gardner
 * timing recovery, optionally emitting click-aware soft LLRs for known-address Chase-1/2.
 */
#include <math.h>
#include <string.h>
#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif

#include "esb.h"

#define MAX_SPS 32

/* Rate-matched real-symmetric Kaiser low-pass FIR half-taps at fs = 8.0 Msps:
 * - 1 Mbps (sps=8): 15-tap, fc=650 kHz, beta=4.0, ENBW=1007 kHz (+6.5 dB vs 4.5 MHz wideband)
 * - 250 kbps (sps=32): 31-tap, fc=360 kHz, beta=4.0, ENBW=545 kHz (+9.2 dB vs 4.5 MHz wideband,
 *   preserving full +-160 kHz nRF24L01+ deviation plus residual CFO margin). */
static const float lpf_1m_half[8] = {
	0.17071185f, 0.15771063f, 0.12351066f, 0.08005726f,
	0.04055381f, 0.01366115f, 0.00092016f, -0.00176958f,
};

static const float lpf_250k_half[16] = {
	0.09046737f,  0.08858360f,  0.08312100f,  0.07461931f,
	0.06389475f,  0.05192957f,  0.03974386f,  0.02827000f,
	0.01824878f,  0.01016161f,  0.00420621f,  0.00031535f,
	-0.00178903f, -0.00251922f, -0.00233784f, -0.00168165f,
};

/* Normalized full-symbol Gaussian matched-filter weights for 1M (sps=8) and 250k (sps=32). */
static const float gmf_1m[8] = {
	0.04f, 0.10f, 0.16f, 0.20f, 0.20f, 0.16f, 0.10f, 0.04f,
};

static const float gmf_250k[32] = {
	0.00799521f, 0.01010689f, 0.01257823f, 0.01541117f,
	0.01858942f, 0.02207549f, 0.02580886f, 0.02970581f,
	0.03366110f, 0.03755167f, 0.04124244f, 0.04459371f,
	0.04746975f, 0.04974788f, 0.05132704f, 0.05213533f,
	0.05213533f, 0.05132704f, 0.04974788f, 0.04746975f,
	0.04459371f, 0.04124244f, 0.03755167f, 0.03366110f,
	0.02970581f, 0.02580886f, 0.02207549f, 0.01858942f,
	0.01541117f, 0.01257823f, 0.01010689f, 0.00799521f,
};

/* Derotate `iq[0..nsamp-1]` by `-cfo_rad` and apply a zero-phase-delay real-symmetric Kaiser
 * pre-discriminator LPF matched to 1 Mbps (sps=8) or 250 kbps (sps=32). `out` must not alias `iq`. */
int esb_demod_prefilter(const cf *iq, int nsamp, double cfo_rad, int sps, cf *out)
{
	enum { BLK = 512, MAX_HALF = 15 };
	const float *h;
	int half;

	if (!iq || !out || iq == out || nsamp <= 0)
		return 0;
	if (sps == 8) {
		h = lpf_1m_half;
		half = 7;
	} else if (sps == 32) {
		h = lpf_250k_half;
		half = 15;
	} else {
		return 0;
	}

	float dr[BLK + 2 * MAX_HALF];
	float di[BLK + 2 * MAX_HALF];
	const int do_rot = fabs(cfo_rad) > 1e-9;
	const double sr = do_rot ? cos(-cfo_rad) : 1.0;
	const double si = do_rot ? sin(-cfo_rad) : 0.0;

	for (int base = 0; base < nsamp; base += BLK) {
		int len = nsamp - base;

		if (len > BLK)
			len = BLK;
		int k0 = base - half;
		int k_lo = k0 < 0 ? 0 : k0;
		int k_hi = base + len + half;

		if (k_hi > nsamp)
			k_hi = nsamp;
		int lead = k_lo - k0;
		int total_in = len + 2 * half;
		int tail_start = k_hi - k0;

		if (lead > 0) {
			memset(dr, 0, (size_t)lead * sizeof(float));
			memset(di, 0, (size_t)lead * sizeof(float));
		}
		if (tail_start < total_in) {
			size_t rem = (size_t)(total_in - tail_start);

			memset(dr + tail_start, 0, rem * sizeof(float));
			memset(di + tail_start, 0, rem * sizeof(float));
		}
		if (!do_rot) {
			for (int k = k_lo; k < k_hi; k++) {
				int j = k - k0;

				dr[j] = crealf(iq[k]);
				di[j] = cimagf(iq[k]);
			}
		} else {
			double ph = -cfo_rad * (double)k_lo;
			double cr = cos(ph);
			double ci = sin(ph);

			for (int k = k_lo; k < k_hi; k++) {
				int j = k - k0;
				double xr = (double)crealf(iq[k]);
				double xi = (double)cimagf(iq[k]);

				dr[j] = (float)(xr * cr - xi * ci);
				di[j] = (float)(xr * ci + xi * cr);
				double ncr = cr * sr - ci * si;

				ci = cr * si + ci * sr;
				cr = ncr;
			}
		}

		int i = 0;
#if defined(__ARM_NEON)
		float *outf = (float *)(void *)(out + base);

		for (; i + 4 <= len; i += 4) {
			int c = i + half;
			float32x4_t ar = vmulq_n_f32(vld1q_f32(dr + c), h[0]);
			float32x4_t ai = vmulq_n_f32(vld1q_f32(di + c), h[0]);

			for (int k = 1; k <= half; k++) {
				float32x4_t vr = vaddq_f32(vld1q_f32(dr + c - k), vld1q_f32(dr + c + k));
				float32x4_t vi = vaddq_f32(vld1q_f32(di + c - k), vld1q_f32(di + c + k));

				ar = vmlaq_n_f32(ar, vr, h[k]);
				ai = vmlaq_n_f32(ai, vi, h[k]);
			}
			float32x4x2_t res = { .val = { ar, ai } };

			vst2q_f32(outf + 2 * i, res);
		}
#endif
		for (; i < len; i++) {
			int c = i + half;
			float ar = h[0] * dr[c];
			float ai = h[0] * di[c];

			for (int k = 1; k <= half; k++) {
				ar += h[k] * (dr[c - k] + dr[c + k]);
				ai += h[k] * (di[c - k] + di[c + k]);
			}
			out[base + i] = ar + ai * I;
		}
	}
	return nsamp;
}

/* Fast rational atan2f approximation (max error < 0.005 rad = 0.28 deg, ~8x faster than libm). */
static inline float fast_atan2f(float y, float x)
{
	const float pi = 3.14159265f;
	const float pi2 = 1.57079633f;
	float ax = fabsf(x), ay = fabsf(y);

	if (ax < 1e-20f && ay < 1e-20f)
		return 0.0f;
	float a = (ax < ay) ? (ax / ay) : (ay / ax);
	float s = a * a;
	float r = ((-0.0464964749f * s + 0.15931422f) * s - 0.327622764f) * s * a + a;

	if (ay > ax)
		r = pi2 - r;
	if (x < 0.0f)
		r = pi - r;
	return y < 0.0f ? -r : r;
}

#if defined(__ARM_NEON)
static inline float32x4_t neon_atan2f(float32x4_t y, float32x4_t x)
{
	const float32x4_t v_zero = vdupq_n_f32(0.0f);
	const float32x4_t v_eps = vdupq_n_f32(1e-20f);
	const float32x4_t v_pi = vdupq_n_f32(3.14159265f);
	const float32x4_t v_pi2 = vdupq_n_f32(1.57079633f);
	const float32x4_t c0 = vdupq_n_f32(-0.0464964749f);
	const float32x4_t c1 = vdupq_n_f32(0.15931422f);
	const float32x4_t c2 = vdupq_n_f32(-0.327622764f);

	float32x4_t ax = vabsq_f32(x);
	float32x4_t ay = vabsq_f32(y);
	float32x4_t mn = vminq_f32(ax, ay);
	float32x4_t mx = vmaxq_f32(ax, ay);
	float32x4_t denom = vmaxq_f32(mx, v_eps);
	/* 1 Newton-Raphson step -> ~16-bit reciprocal accuracy (exceeds 0.005 rad polynomial). */
	float32x4_t inv = vrecpeq_f32(denom);

	inv = vmulq_f32(inv, vrecpsq_f32(denom, inv));
	float32x4_t a = vmulq_f32(mn, inv);
	float32x4_t s = vmulq_f32(a, a);
	float32x4_t poly = vmlaq_f32(c2, s, vmlaq_f32(c1, s, c0));
	float32x4_t r = vmlaq_f32(a, vmulq_f32(poly, s), a);

	r = vbslq_f32(vcgtq_f32(ay, ax), vsubq_f32(v_pi2, r), r);
	r = vbslq_f32(vcltq_f32(x, v_zero), vsubq_f32(v_pi, r), r);
	r = vbslq_f32(vcltq_f32(y, v_zero), vnegq_f32(r), r);
	return vbslq_f32(vcltq_f32(mx, v_eps), v_zero, r);
}
#endif

static void seg_estimate(const float *freq, const float *pwr, int lo, int hi, float noise_floor,
			 int *act_first_out, int *act_last_out,
			 double *mean_freq_out, float *mean_pwr_out, float *p_thr_out)
{
	float peak_p = 0.0f;

	for (int i = lo; i < hi; i++)
		if (pwr[i] > peak_p)
			peak_p = pwr[i];

	/* Anchor envelope threshold to noise_floor instead of aggressive 0.20*peak_p so fading
	 * dips, PA ramp-up preambles, and low-SNR CRC tails are never trimmed prematurely. */
	float p_thr = 0.08f * peak_p;

	if (noise_floor > 0.0f) {
		float nf_thr = 2.0f * noise_floor;

		if (nf_thr > p_thr)
			p_thr = nf_thr;
		if (p_thr > 0.40f * peak_p)
			p_thr = 0.40f * peak_p;
	}
	float p_sum = 0.0f, f_sum = 0.0f;
	float f_min = 1e9f, f_max = -1e9f;
	int active_n = 0, valid_f_n = 0, act_first = lo, act_last = hi;

	while (act_first < hi && pwr[act_first] < p_thr)
		act_first++;
	while (act_last > act_first && pwr[act_last - 1] < p_thr)
		act_last--;
	if (act_first >= act_last) {
		act_first = lo;
		act_last = hi;
	}
	/* Stride to ~1000..2048 representative active samples using an odd stride coprime to
	 * 2/4/5/8/32 (preventing harmonic aliasing with sps or periodic packet spacings) and
	 * copy valid frequencies into an L1-resident buffer so 2-means runs in ~60 us. */
	int act_len = act_last - act_first;
	int step = act_len > 2048 ? (((act_len + 2047) / 2048) | 1) : 1;

	if (step > 1 && (step % 5) == 0)
		step += 2;
	float fbuf[2048];

	for (int i = act_first; i < act_last; i += step) {
		if (pwr[i] >= p_thr) {
			float f = freq[i];

			p_sum += pwr[i];
			active_n++;
			/* Ignore +-pi phase-wrap / inter-packet PA-turnaround spikes (> 1.5 MHz). */
			if (fabsf(f) <= 1.2f && valid_f_n < 2048) {
				fbuf[valid_f_n++] = f;
				f_sum += f;
				if (f < f_min)
					f_min = f;
				if (f > f_max)
					f_max = f;
			}
		}
	}

	double mean = 0.0;

	if (valid_f_n >= 4 && f_max > f_min + 1e-4f) {
		/* Initialize 2-means at the outlier-trimmed sample mean (NOT 0.5*(f_min+f_max),
		 * which a single +pi turnaround spike shifts into an empty region so 2-means
		 * clusters {all FSK bits} vs {spikes} and ruins CFO for the entire burst!). */
		float mid = f_sum / (float)valid_f_n;

		for (int iter = 0; iter < 8; iter++) {
			float lo_s = 0.0f, hi_s = 0.0f;
			int lo_n = 0, hi_n = 0;
			float max_dev = iter == 0 ? 1.2f : 0.60f;
			float dead = iter >= 2 ? 0.04f : 0.0f;

			for (int i = 0; i < valid_f_n; i++) {
				float f = fbuf[i];
				float d = fabsf(f - mid);

				if (d > max_dev || d < dead)
					continue;
				if (f <= mid) {
					lo_s += f;
					lo_n++;
				} else {
					hi_s += f;
					hi_n++;
				}
			}
			if (lo_n == 0 || hi_n == 0)
				break;
			float next_mid = 0.5f * (lo_s / (float)lo_n + hi_s / (float)hi_n);
			float delta = fabsf(next_mid - mid);

			mid = next_mid;
			if (iter >= 1 && delta < 0.002f)
				break;
		}
		mean = (double)mid;
	}

	if (mean_freq_out)
		*mean_freq_out = mean;
	if (mean_pwr_out)
		*mean_pwr_out = active_n > 0 ? (p_sum / (float)active_n) : 0.0f;
	if (p_thr_out)
		*p_thr_out = p_thr;
	if (act_first_out)
		*act_first_out = act_first;
	if (act_last_out)
		*act_last_out = act_last;
}

int esb_demod_prep(const cf *iq, int nsamp, float *freq, float *pwr,
		   double *mean_freq, float *mean_pwr, float *p_thr_out,
		   int *act_first_out, int *act_last_out)
{
	if (!iq || !freq || !pwr || nsamp < 4) {
		if (mean_freq)
			*mean_freq = 0.0;
		if (mean_pwr)
			*mean_pwr = 0.0f;
		if (p_thr_out)
			*p_thr_out = 0.0f;
		if (act_first_out)
			*act_first_out = 0;
		if (act_last_out)
			*act_last_out = 0;
		return 0;
	}

	int nf = nsamp - 1;
	int n = 0;

#if defined(__ARM_NEON)
	const float *iqf = (const float *)(const void *)iq;

	if (nf >= 8) {
		float32x4x2_t prev = vld2q_f32(iqf);

		for (; n + 8 <= nf; n += 4) {
			float32x4x2_t nxt = vld2q_f32(iqf + 2 * (n + 4));
			float32x4_t cur_r = vextq_f32(prev.val[0], nxt.val[0], 1);
			float32x4_t cur_i = vextq_f32(prev.val[1], nxt.val[1], 1);
			float32x4_t re = vmlaq_f32(vmulq_f32(cur_r, prev.val[0]), cur_i, prev.val[1]);
			float32x4_t im = vmlsq_f32(vmulq_f32(cur_i, prev.val[0]), cur_r, prev.val[1]);
			float32x4_t pv = vmlaq_f32(vmulq_f32(cur_r, cur_r), cur_i, cur_i);

			vst1q_f32(freq + n, neon_atan2f(im, re));
			vst1q_f32(pwr + n, pv);
			prev = nxt;
		}
	}
	for (; n + 4 <= nf; n += 4) {
		float32x4x2_t prev = vld2q_f32(iqf + 2 * n);
		float32x4x2_t cur = vld2q_f32(iqf + 2 * (n + 1));
		float32x4_t re = vmlaq_f32(vmulq_f32(cur.val[0], prev.val[0]), cur.val[1], prev.val[1]);
		float32x4_t im = vmlsq_f32(vmulq_f32(cur.val[1], prev.val[0]), cur.val[0], prev.val[1]);
		float32x4_t pv = vmlaq_f32(vmulq_f32(cur.val[0], cur.val[0]), cur.val[1], cur.val[1]);

		vst1q_f32(freq + n, neon_atan2f(im, re));
		vst1q_f32(pwr + n, pv);
	}
#endif
	for (; n < nf; n++) {
		float ar = crealf(iq[n + 1]), ai = cimagf(iq[n + 1]);
		float pr = crealf(iq[n]), pi_v = cimagf(iq[n]);
		float re = ar * pr + ai * pi_v;
		float im = ai * pr - ar * pi_v;
		float p = ar * ar + ai * ai;

		freq[n] = fast_atan2f(im, re);
		pwr[n] = p;
	}

	if (mean_freq || mean_pwr || p_thr_out || act_first_out || act_last_out)
		seg_estimate(freq, pwr, 0, nf, 0.0f, act_first_out, act_last_out, mean_freq, mean_pwr, p_thr_out);
	return nf;
}

static void seg_push_or_merge(const float *freq, const float *pwr, int rs, int re, float noise_floor,
			      struct esb_demod_seg *segs, int *n_segs, int max_segs)
{
	if (re - rs < 160)
		return;
	struct esb_demod_seg cur;

	seg_estimate(freq, pwr, rs, re, noise_floor, &cur.first, &cur.last, &cur.mean_freq, &cur.mean_pwr, &cur.p_thr);
	if (cur.last - cur.first < 120)
		return;
	if (*n_segs > 0) {
		struct esb_demod_seg *prev = &segs[*n_segs - 1];
		float p_lo = prev->mean_pwr < cur.mean_pwr ? prev->mean_pwr : cur.mean_pwr;
		float p_hi = prev->mean_pwr > cur.mean_pwr ? prev->mean_pwr : cur.mean_pwr;

		/* Merge adjacent active runs from the same transmitter (within 6 dB power & 60 kHz CFO)
		 * in O(1) without re-scanning the growing prefix. */
		if (p_hi <= 4.0f * p_lo + 1e-12f && fabs(cur.mean_freq - prev->mean_freq) <= 0.047) {
			double w0 = (double)(prev->last - prev->first);
			double w1 = (double)(cur.last - cur.first);
			double inv = 1.0 / (w0 + w1);

			prev->last = cur.last;
			prev->mean_freq = (prev->mean_freq * w0 + cur.mean_freq * w1) * inv;
			prev->mean_pwr = (float)(((double)prev->mean_pwr * w0 + (double)cur.mean_pwr * w1) * inv);
			if (cur.p_thr < prev->p_thr)
				prev->p_thr = cur.p_thr;
			return;
		}
	}
	if (*n_segs < max_segs) {
		segs[(*n_segs)++] = cur;
	} else if (max_segs > 0) {
		struct esb_demod_seg *prev = &segs[max_segs - 1];
		double w0 = (double)(prev->last - prev->first) * (double)prev->mean_pwr;
		double w1 = (double)(cur.last - cur.first) * (double)cur.mean_pwr;

		prev->last = cur.last;
		if (w0 + w1 > 0.0)
			prev->mean_freq = (prev->mean_freq * w0 + cur.mean_freq * w1) / (w0 + w1);
		if (cur.mean_pwr > prev->mean_pwr)
			prev->mean_pwr = cur.mean_pwr;
		if (cur.p_thr < prev->p_thr)
			prev->p_thr = cur.p_thr;
	}
}

/* Split a burst into active segments with independent local power thresholds and CFO estimates so a
 * strong nearby ACK/monitor (-41 dBm, -142 kHz) sharing a burst with weaker video packets (-76 dBm,
 * +167 kHz) never trims out or CFO-biases the weaker transmitter. */
int esb_demod_segments(const float *freq, const float *pwr, int nf, float noise_floor,
		       struct esb_demod_seg *segs, int max_segs)
{
	enum { BLK = 64, MAX_BLKS = 1024 };

	if (!freq || !pwr || !segs || max_segs <= 0 || nf < 160)
		return 0;

	int blk_sz = BLK;

	if ((nf + blk_sz - 1) / blk_sz > MAX_BLKS)
		blk_sz = (nf + MAX_BLKS - 1) / MAX_BLKS;
	int nb = (nf + blk_sz - 1) / blk_sz;
	float blk_p[MAX_BLKS];
	float p_min = 1e30f, p_max = 0.0f;

	for (int b = 0; b < nb; b++) {
		int s = b * blk_sz;
		int e = s + blk_sz;

		if (e > nf)
			e = nf;
		float sum = 0.0f;

		for (int i = s; i < e; i++)
			sum += pwr[i];
		float mp = sum / (float)(e - s);

		blk_p[b] = mp;
		if (e - s == blk_sz && mp < p_min)
			p_min = mp;
		if (mp > p_max)
			p_max = mp;
	}
	if (p_min > p_max)
		p_min = p_max;
	/* Keep quiet-block detection anchored to the measured DDC p_min (in wideband DDC power
	 * units) so a narrower FFT-bin noise_floor cannot pull q_thr below true DDC thermal noise
	 * and turn inter-packet silence gaps into spurious segments. */
	float eff_floor = (noise_floor > 0.0f && p_min < noise_floor) ? p_min : noise_floor;
	if (eff_floor <= 0.0f)
		eff_floor = p_min;

	int use_quiet = (p_max > 4.0f * p_min && p_max > 0.0f);
	float q_thr = (p_min > 0.0f) ? (2.5f * p_min) : (1e-6f * p_max);
	int n_segs = 0;
	int in_run = 0, run_start = 0, last_act = 0, quiet_run = 0, run_from_step = 0;
	double run_p_sum = 0.0;
	int run_blks = 0;

	for (int b = 0; b < nb; b++) {
		float mp = blk_p[b];
		int is_q = use_quiet && (mp < q_thr);

		if (is_q) {
			quiet_run++;
			if (in_run && quiet_run >= 2) {
				int rs = (!run_from_step && run_start > 0) ? (run_start - 1) * blk_sz : run_start * blk_sz;
				int re = (last_act + 2) * blk_sz;

				if (n_segs > 0 && rs < segs[n_segs - 1].last)
					rs = segs[n_segs - 1].last;
				if (re > nf)
					re = nf;
				seg_push_or_merge(freq, pwr, rs, re, eff_floor, segs, &n_segs, max_segs);
				in_run = 0;
				run_from_step = 0;
				run_p_sum = 0.0;
				run_blks = 0;
			}
			continue;
		}
		quiet_run = 0;
		/* Split immediately on a >8 dB (6.3x) sudden power step between back-to-back transmitters. */
		if (in_run && run_blks >= 2) {
			float avg = (float)(run_p_sum / (double)run_blks);

			if (mp > 6.3f * avg || avg > 6.3f * mp) {
				int rs = (!run_from_step && run_start > 0) ? (run_start - 1) * blk_sz : run_start * blk_sz;
				int re = b * blk_sz;

				if (n_segs > 0 && rs < segs[n_segs - 1].last)
					rs = segs[n_segs - 1].last;
				seg_push_or_merge(freq, pwr, rs, re, eff_floor, segs, &n_segs, max_segs);
				run_start = b;
				run_from_step = 1;
				run_p_sum = 0.0;
				run_blks = 0;
			}
		}
		if (!in_run) {
			in_run = 1;
			run_start = b;
			run_from_step = 0;
			run_p_sum = 0.0;
			run_blks = 0;
		}
		run_p_sum += (double)mp;
		run_blks++;
		last_act = b;
	}
	if (in_run) {
		int rs = (!run_from_step && run_start > 0) ? (run_start - 1) * blk_sz : run_start * blk_sz;
		int re = (last_act + 2) * blk_sz;

		if (n_segs > 0 && rs < segs[n_segs - 1].last)
			rs = segs[n_segs - 1].last;
		if (re > nf)
			re = nf;
		seg_push_or_merge(freq, pwr, rs, re, eff_floor, segs, &n_segs, max_segs);
	}
	if (n_segs == 0) {
		seg_estimate(freq, pwr, 0, nf, eff_floor, &segs[0].first, &segs[0].last,
			     &segs[0].mean_freq, &segs[0].mean_pwr, &segs[0].p_thr);
		n_segs = 1;
	}
	return n_segs;
}

static inline float interp_f(const float *arr, int n, float pos)
{
	if (pos <= 0.0f)
		return arr[0];
	if (pos >= (float)(n - 1))
		return arr[n - 1];
	int i = (int)pos;
	float f = pos - (float)i;

	return arr[i] + f * (arr[i + 1] - arr[i]);
}

static inline float soft_llr_click_aware(float sym, float p_sym, float max_dev)
{
	if (sym > max_dev)
		sym = max_dev;
	else if (sym < -max_dev)
		sym = -max_dev;
	return sym * sqrtf(p_sym > 0.0f ? p_sym : 0.0f);
}

int esb_demod_slice_soft(const float *freq, const float *pwr, int nf, int act_first, int act_last,
			 int sps, double mean_freq, float p_thr, uint8_t *bits, float *llr,
			 int max_bits, int *start_sample_out)
{
	if (!freq || !pwr || !bits || nf < sps || sps < 2 || sps > MAX_SPS || max_bits <= 0)
		return 0;

	int pad = 4 * sps;
	int lo = act_first > pad ? act_first - pad : 0;
	int hi = act_last + pad < nf ? act_last + pad : nf;

	if (hi - lo < sps) {
		lo = 0;
		hi = nf;
	}

	const float bias = (float)((double)sps * mean_freq);
	const float p_thr_sym = p_thr * (float)sps * 0.5f;
	float metric[MAX_SPS] = { 0 };
	int nsym[MAX_SPS] = { 0 };
	const int mask = (sps & (sps - 1)) == 0 ? (sps - 1) : 0;

	/* Single O(search_len) sliding-window pass over up to 256 symbols evaluates all `sps` phases. */
	int search_hi = lo + 256 * sps;

	if (search_hi > hi)
		search_hi = hi;
	float win_f = 0.0f, win_p = 0.0f;

	for (int j = 0; j < sps; j++) {
		win_f += freq[lo + j];
		win_p += pwr[lo + j];
	}
	int phase = 0;

	for (int start = lo; start + sps <= search_hi; start++) {
		if (win_p >= p_thr_sym) {
			metric[phase] += fabsf(win_f - bias);
			nsym[phase]++;
		}
		if (mask)
			phase = (phase + 1) & mask;
		else if (++phase == sps)
			phase = 0;
		if (start + sps < search_hi) {
			win_f += freq[start + sps] - freq[start];
			win_p += pwr[start + sps] - pwr[start];
		}
	}

	int best_phase = 0;
	float best_metric = -1.0f;

	for (int p = 0; p < sps; p++) {
		if (nsym[p] > 0) {
			float m = metric[p] / (float)nsym[p];

			if (m > best_metric) {
				best_metric = m;
				best_phase = p;
			}
		}
	}

	int s0 = lo + best_phase;
	int nbits = 0;
	float pos = (float)s0;
	const float fsps = (float)sps;
	const float fhi = (float)hi;
	float prev_sym = 0.0f;
	int have_prev = 0;
	const float mf = (float)mean_freq;

	if (start_sample_out)
		*start_sample_out = s0;
	/* Slice [s0, hi) with full-symbol Gaussian matched filter + Gardner zero-crossing timing
	 * recovery so continuous multi-packet bursts stay locked across crystal ppm drift and
	 * non-integer inter-packet turnarounds. */
	if (sps == 4) {
		while (pos + 4.0f <= fhi && nbits < max_bits) {
			int i = (int)pos;
			float f = pos - (float)i;
			float f0 = freq[i], f1 = freq[i + 1], f2 = freq[i + 2], f3 = freq[i + 3];
			float f4 = (i + 4 < nf) ? freq[i + 4] : f3;
			float sym = 0.15f * (1.0f - f) * f0 + (0.35f - 0.20f * f) * f1 +
				    0.35f * f2 + (0.15f + 0.20f * f) * f3 + 0.15f * f * f4 - mf;

			if (llr) {
				float p_sym = 0.25f * (pwr[i] + pwr[i + 1] + pwr[i + 2] + pwr[i + 3]);

				llr[nbits] = soft_llr_click_aware(sym, p_sym, 0.45f);
			}
			bits[nbits++] = sym > 0.0f ? 1u : 0u;
			if (have_prev && i > 0) {
				int mi = f >= 0.5f ? i : i - 1;

				if (pwr[mi] >= p_thr) {
					float y_mid = (f >= 0.5f)
							      ? (freq[i] + (f - 0.5f) * (f1 - freq[i]) - mf)
							      : (freq[i - 1] + (f + 0.5f) * (freq[i] - freq[i - 1]) - mf);

					if (fabsf(y_mid) <= 0.65f && fabsf(sym) <= 0.65f) {
						if ((sym > 0.0f) != (prev_sym > 0.0f)) {
							float denom = fabsf(sym - prev_sym) + 0.15f;
							float err = y_mid / denom;

							if (sym > prev_sym)
								err = -err;
							if (err > 0.5f)
								err = 0.5f;
							else if (err < -0.5f)
								err = -0.5f;
							pos += 0.24f * err;
						} else if (nbits < 32 &&
							   fabsf(sym) < 0.20f * fabsf(y_mid) &&
							   fabsf(prev_sym) < 0.20f * fabsf(y_mid)) {
							pos += 1.0f;
						}
					}
				}
			}
			prev_sym = sym;
			have_prev = 1;
			pos += 4.0f;
		}
		return nbits;
	}
	while (pos + fsps <= fhi && nbits < max_bits) {
		float sym;
		int i0 = (int)(pos + 0.5f);

		if (i0 < 0)
			i0 = 0;
		if (i0 + sps > nf)
			break;
		if (sps == 8) {
			float d = 0.0f;

			for (int j = 0; j < 8; j++)
				d += gmf_1m[j] * freq[i0 + j];
			sym = d - mf;
		} else if (sps == 32) {
			float d = 0.0f;

			for (int j = 0; j < 32; j++)
				d += gmf_250k[j] * freq[i0 + j];
			sym = d - mf;
		} else {
			float d = 0.0f;
			int j0 = sps >> 2;
			int j1 = sps - j0;

			for (int j = j0; j < j1; j++)
				d += freq[i0 + j];
			sym = d / (float)(j1 - j0) - mf;
		}
		if (llr) {
			float ps = 0.0f;

			for (int j = 0; j < sps; j++)
				ps += pwr[i0 + j];
			llr[nbits] = soft_llr_click_aware(sym, ps / fsps, 0.25f);
		}
		bits[nbits++] = sym > 0.0f ? 1u : 0u;

		if (have_prev) {
			float mid = pos - 0.5f;
			int mi = (int)(mid + 0.5f);

			if (mi >= 0 && mi < nf && pwr[mi] >= p_thr) {
				float y_mid = interp_f(freq, nf, mid) - mf;

				if ((sym > 0.0f) != (prev_sym > 0.0f)) {
					float denom = fabsf(sym - prev_sym) + 0.15f;
					float err = y_mid / denom;

					if (sym > prev_sym)
						err = -err;
					if (err > 0.5f)
						err = 0.5f;
					else if (err < -0.5f)
						err = -0.5f;
					pos += 0.16f * fsps * err;
				} else if (fabsf(sym) < 0.20f * fabsf(y_mid) && fabsf(prev_sym) < 0.20f * fabsf(y_mid)) {
					/* Escape exact ±0.5-bit zero-crossing equilibrium on preamble transitions. */
					pos += 0.25f * fsps;
				}
			}
		}
		prev_sym = sym;
		have_prev = 1;
		pos += fsps;
	}
	return nbits;
}

int esb_demod_slice(const float *freq, const float *pwr, int nf, int act_first, int act_last,
		    int sps, double mean_freq, float p_thr, uint8_t *bits, int max_bits, int *start_sample_out)
{
	return esb_demod_slice_soft(freq, pwr, nf, act_first, act_last, sps, mean_freq, p_thr,
				    bits, NULL, max_bits, start_sample_out);
}

int esb_demod_into(const cf *iq, int nsamp, int sps, float *freq, float *pwr,
		   uint8_t *bits, int max_bits, double *mean_freq, float *mean_pwr)
{
	double mw = 0.0;
	float mp = 0.0f, p_thr = 0.0f;
	int af = 0, al = 0;
	int nf = esb_demod_prep(iq, nsamp, freq, pwr, &mw, &mp, &p_thr, &af, &al);

	if (mean_freq)
		*mean_freq = mw;
	if (mean_pwr)
		*mean_pwr = mp;
	if (nf < sps)
		return 0;
	return esb_demod_slice(freq, pwr, nf, af, al, sps, mw, p_thr, bits, max_bits, NULL);
}
