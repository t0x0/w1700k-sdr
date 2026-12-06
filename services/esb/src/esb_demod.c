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

/* ---- Preamble/Address-Aided CFO Refinement & 4-State GFSK Viterbi MLSE (PSP + SOVA) ---------- */

/* Abramowitz & Stegun 7.1.26 erf(x) (max error < 1.5e-7; avoids pulling libm erff tables). */
static float fast_erff(float x)
{
	float ax = fabsf(x);
	float t = 1.0f / (1.0f + 0.3275911f * ax);
	float poly = (((((1.061405429f * t - 1.453152027f) * t) + 1.421413741f) * t - 0.284496736f) * t +
		      0.254829592f) * t;
	float y = 1.0f - poly * expf(-ax * ax);

	return x < 0.0f ? -y : y;
}

/* Exact BT=0.5 3-symbol Gaussian frequency pulse g[0..3*sps-1] normalized so steady +1 yields
 * unit mean instantaneous frequency per sample across each symbol period. */
static void gfsk_pulse_bt05(int sps, float *g)
{
	const float k_erf = 2.66822313f;	/* sqrt(2) * pi * BT / sqrt(ln 2) for BT = 0.5 */
	const float half_n = 0.5f * (float)(3 * sps - 1);
	const float inv_sps = 1.0f / (float)sps;

	for (int i = 0; i < 3 * sps; i++) {
		float t = ((float)i - half_n) * inv_sps;

		g[i] = 0.5f * (fast_erff(k_erf * (t + 0.5f)) - fast_erff(k_erf * (t - 0.5f)));
	}
	float sum = 0.0f;

	for (int j = 0; j < sps; j++)
		sum += g[j] + g[j + sps] + g[j + 2 * sps];
	float norm = sum > 1e-9f ? ((float)sps / sum) : 1.0f;

	for (int i = 0; i < 3 * sps; i++)
		g[i] *= norm;
}

/* Generate conjugate complex BT=0.5 GFSK reference waveform exp(-j * phi[n]) for `bits[0..nb-1]`
 * with left/right boundary bits `prev_bit`/`next_bit` (-1 for neutral zero boundary). */
static void gfsk_conj_ref(const uint8_t *bits, int nb, int prev_bit, int next_bit,
			  int sps, float h_mod, const float *g, float *rr, float *ri)
{
	const float dev = (float)(M_PI * (double)h_mod / (double)sps);
	const float *g_next = g;
	const float *g_cur = g + sps;
	const float *g_prev = g + 2 * sps;
	float ph = 0.0f;

	for (int k = 0; k < nb; k++) {
		float bp = (k > 0) ? (bits[k - 1] ? 1.0f : -1.0f)
				   : (prev_bit < 0 ? 0.0f : (prev_bit ? 1.0f : -1.0f));
		float bc = bits[k] ? 1.0f : -1.0f;
		float bn = (k + 1 < nb) ? (bits[k + 1] ? 1.0f : -1.0f)
					: (next_bit < 0 ? 0.0f : (next_bit ? 1.0f : -1.0f));
		int base = k * sps;

		for (int j = 0; j < sps; j++) {
			rr[base + j] = cosf(ph);
			ri[base + j] = -sinf(ph);
			ph += dev * (bp * g_prev[j] + bc * g_cur[j] + bn * g_next[j]);
		}
	}
}

struct cfo_match_res {
	float score;
	double dw_rad;
	int offset;
};

/* Search derotated window `xr/xi[0..win_n-1]` for modulation-stripped reference `rr/ri[0..ref_n-1]`
 * using `n_blk` coherent sub-blocks across 9 coarse CFO bins in [-0.12, +0.12] rad/sample, then
 * refine the winning match with full-resolution lag autocorrelation over `[trim, ref_n - trim)`. */
static __attribute__((noinline)) void cfo_correlate_ref(const float *xr, const float *xi, int win_n,
			      const float *rr, const float *ri, int ref_n,
			      int step_o, int n_blk, int trim, int lag_fine,
			      struct cfo_match_res *best)
{
	enum { N_GRID = 9, MAX_BLK = 16 };
	static const float grid_dw[N_GRID] = {
		-0.12f, -0.09f, -0.06f, -0.03f, 0.0f, 0.03f, 0.06f, 0.09f, 0.12f
	};

	if (win_n < ref_n || ref_n < 16 || n_blk < 2 || n_blk > MAX_BLK)
		return;

	int blk_len = ref_n / n_blk;

	if (blk_len < 1) {
		n_blk = ref_n;
		if (n_blk > MAX_BLK)
			n_blk = MAX_BLK;
		blk_len = ref_n / n_blk;
	}
	float g_cr[N_GRID][MAX_BLK], g_ci[N_GRID][MAX_BLK];

	for (int gi = 0; gi < N_GRID; gi++) {
		float w = grid_dw[gi];

		for (int b = 0; b < n_blk; b++) {
			float center = ((float)b + 0.5f) * (float)blk_len;
			float ang = -w * center;

			g_cr[gi][b] = cosf(ang);
			g_ci[gi][b] = sinf(ang);
		}
	}

	/* Sliding energy prefix for fast normalized correlation magnitude. */
	int lim = win_n - ref_n + 1;
	float best_sc = -1.0f;
	int best_o = -1, best_gi = 4;

	for (int o = 0; o < lim; o += step_o) {
		float br[MAX_BLK], bi[MAX_BLK];
		float en = 0.0f;

		for (int b = 0; b < n_blk; b++) {
			int m0 = b * blk_len;
			int m1 = (b + 1 == n_blk) ? ref_n : (m0 + blk_len);
			float sr = 0.0f, si = 0.0f;

			for (int m = m0; m < m1; m++) {
				float a = xr[o + m], c = xi[o + m];
				float d = rr[m], e = ri[m];

				en += a * a + c * c;
				sr += a * d - c * e;
				si += a * e + c * d;
			}
			br[b] = sr;
			bi[b] = si;
		}
		if (en <= 1e-12f)
			continue;
		float inv_norm = 1.0f / sqrtf((float)ref_n * en);

		for (int gi = 0; gi < N_GRID; gi++) {
			float tr = 0.0f, ti = 0.0f;

			for (int b = 0; b < n_blk; b++) {
				tr += br[b] * g_cr[gi][b] - bi[b] * g_ci[gi][b];
				ti += br[b] * g_ci[gi][b] + bi[b] * g_cr[gi][b];
			}
			float sc = sqrtf(tr * tr + ti * ti) * inv_norm;

			if (sc > best_sc) {
				best_sc = sc;
				best_o = o;
				best_gi = gi;
			}
		}
	}

	if (best_o < 0)
		return;

	/* Local +-1 sample refinement when coarse search used stride > 1. */
	if (step_o > 1) {
		int o_lo = best_o > 0 ? best_o - 1 : 0;
		int o_hi = best_o + 1 < lim ? best_o + 1 : lim - 1;

		for (int o = o_lo; o <= o_hi; o++) {
			if (o == best_o)
				continue;
			float br[MAX_BLK], bi[MAX_BLK];
			float en = 0.0f;

			for (int b = 0; b < n_blk; b++) {
				int m0 = b * blk_len;
				int m1 = (b + 1 == n_blk) ? ref_n : (m0 + blk_len);
				float sr = 0.0f, si = 0.0f;

				for (int m = m0; m < m1; m++) {
					float a = xr[o + m], c = xi[o + m];
					float d = rr[m], e = ri[m];

					en += a * a + c * c;
					sr += a * d - c * e;
					si += a * e + c * d;
				}
				br[b] = sr;
				bi[b] = si;
			}
			if (en <= 1e-12f)
				continue;
			float inv_norm = 1.0f / sqrtf((float)ref_n * en);

			for (int gi = 0; gi < N_GRID; gi++) {
				float tr = 0.0f, ti = 0.0f;

				for (int b = 0; b < n_blk; b++) {
					tr += br[b] * g_cr[gi][b] - bi[b] * g_ci[gi][b];
					ti += br[b] * g_ci[gi][b] + bi[b] * g_cr[gi][b];
				}
				float sc = sqrtf(tr * tr + ti * ti) * inv_norm;

				if (sc > best_sc) {
					best_sc = sc;
					best_o = o;
					best_gi = gi;
				}
			}
		}
	}

	if (best_sc <= best->score)
		return;

	/* Full-resolution fine residual CFO via lag autocorrelation on inner [trim, ref_n - trim). */
	double dw0 = (double)grid_dw[best_gi];
	int i0 = trim;
	int i1 = ref_n - trim;

	if (i1 - i0 <= lag_fine + 2) {
		i0 = 0;
		i1 = ref_n;
	}
	int lag = lag_fine;

	if (lag > 40)
		lag = 40;
	if (lag >= i1 - i0)
		lag = (i1 - i0) / 2;
	if (lag < 1)
		lag = 1;

	double ac_r = 0.0, ac_i = 0.0;
	double sr_step = cos(-dw0), si_step = sin(-dw0);
	double cr = cos(-dw0 * (double)i0), ci = sin(-dw0 * (double)i0);
	double cr_l = cos(-dw0 * (double)(i0 + lag)), ci_l = sin(-dw0 * (double)(i0 + lag));

	for (int m = i0; m + lag < i1; m++) {
		int m2 = m + lag;
		/* y0 = x[o+m] * ref[m] * exp(-j*dw0*m) */
		double xr0 = (double)xr[best_o + m], xi0 = (double)xi[best_o + m];
		double yr0 = xr0 * (double)rr[m] - xi0 * (double)ri[m];
		double yi0 = xr0 * (double)ri[m] + xi0 * (double)rr[m];
		double z0r = yr0 * cr - yi0 * ci;
		double z0i = yr0 * ci + yi0 * cr;

		double xr1 = (double)xr[best_o + m2], xi1 = (double)xi[best_o + m2];
		double yr1 = xr1 * (double)rr[m2] - xi1 * (double)ri[m2];
		double yi1 = xr1 * (double)ri[m2] + xi1 * (double)rr[m2];
		double z1r = yr1 * cr_l - yi1 * ci_l;
		double z1i = yr1 * ci_l + yi1 * cr_l;

		ac_r += z1r * z0r + z1i * z0i;
		ac_i += z1i * z0r - z1r * z0i;

		double ncr = cr * sr_step - ci * si_step;
		ci = cr * si_step + ci * sr_step;
		cr = ncr;
		double ncrl = cr_l * sr_step - ci_l * si_step;
		ci_l = cr_l * si_step + ci_l * sr_step;
		cr_l = ncrl;
	}
	double fine = (ac_r * ac_r + ac_i * ac_i > 1e-24) ? (atan2(ac_i, ac_r) / (double)lag) : 0.0;
	double dw_tot = dw0 + fine;

	if (dw_tot > 0.16)
		dw_tot = 0.16;
	else if (dw_tot < -0.16)
		dw_tot = -0.16;

	best->score = best_sc;
	best->dw_rad = dw_tot;
	best->offset = best_o;
}

int esb_demod_refine_cfo(const cf *iq, int nsamp, int act_first, int act_last, int sps,
			 double init_cfo_rad, const struct esb_known_addr *known, int n_known,
			 struct esb_cfo_ref *out)
{
	enum { REF_WIN_MAX = 640, REF_MAX = 320, MAX_KNOWN_TRY = 16 };

	if (!out)
		return 0;
	float h_nom = (sps == 32) ? 1.28f : 0.32f;

	out->cfo_rad = init_cfo_rad;
	out->h_mod = h_nom;
	out->score = 0.0f;
	out->anchor_sample = -1;
	out->anchor_is_known = 0;

	if (!iq || nsamp < 16 * sps || (sps != 4 && sps != 8 && sps != 32))
		return 0;

	const int dec = (sps == 32) ? 4 : 1;
	const int sps_e = sps / dec;
	int pad = 4 * sps;
	int lo = act_first > pad ? act_first - pad : 0;
	int hi = act_last + pad < nsamp ? act_last + pad : nsamp;

	if (hi - lo < 16 * sps) {
		lo = 0;
		hi = nsamp;
	}
	int win_n = (hi - lo) / dec;

	if (win_n > REF_WIN_MAX)
		win_n = REF_WIN_MAX;
	if (win_n < 12 * sps_e)
		return 0;

	/* Derotate prefix [lo, lo + win_n * dec) by -init_cfo_rad (and boxcar-decimate 4x for 250k). */
	float xr[REF_WIN_MAX], xi[REF_WIN_MAX];
	double sr = cos(-init_cfo_rad), si = sin(-init_cfo_rad);
	double cr = 1.0, ci = 0.0;

	if (dec == 1) {
		for (int i = 0; i < win_n; i++) {
			double a = (double)crealf(iq[lo + i]);
			double b = (double)cimagf(iq[lo + i]);

			xr[i] = (float)(a * cr - b * ci);
			xi[i] = (float)(a * ci + b * cr);
			double ncr = cr * sr - ci * si;

			ci = cr * si + ci * sr;
			cr = ncr;
		}
	} else {
		const float inv_d = 1.0f / (float)dec;

		for (int i = 0; i < win_n; i++) {
			double sumr = 0.0, sumi = 0.0;

			for (int d = 0; d < dec; d++) {
				int idx = lo + i * dec + d;
				double a = (double)crealf(iq[idx]);
				double b = (double)cimagf(iq[idx]);

				sumr += a * cr - b * ci;
				sumi += a * ci + b * cr;
				double ncr = cr * sr - ci * si;

				ci = cr * si + ci * sr;
				cr = ncr;
			}
			xr[i] = (float)sumr * inv_d;
			xi[i] = (float)sumi * inv_d;
		}
	}

	float g[3 * 8];
	float rr[REF_MAX], ri[REF_MAX];

	gfsk_pulse_bt05(sps_e, g);

	/* 1. Try confirmed known addresses first (up to 40-bit coherent integration -> <2 kHz std). */
	struct cfo_match_res best = { .score = 0.0f, .dw_rad = 0.0, .offset = -1 };
	int best_known_idx = -1;

	if (known && n_known > 0) {
		int tries = n_known < MAX_KNOWN_TRY ? n_known : MAX_KNOWN_TRY;
		int step_o = (sps_e >= 8) ? 2 : 1;

		for (int ki = 0; ki < tries; ki++) {
			int alen = known[ki].addr_len;

			if (alen < ESB_ADDR_MIN || alen > ESB_ADDR_MAX)
				continue;
			uint8_t abits[ESB_ADDR_MAX * 8];
			int nb = alen * 8;
			int is_xn = (known[ki].kind == ESB_XN297 || known[ki].kind == ESB_XN297_ENHANCED);

			for (int j = 0; j < alen; j++) {
				uint8_t byte = known[ki].addr[j];

				if (is_xn)
					byte ^= xn297_scramble[j];
				for (int bit = 0; bit < 8; bit++)
					abits[j * 8 + bit] = (uint8_t)((byte >> (7 - bit)) & 1u);
			}
			int ref_n = nb * sps_e;

			if (ref_n > REF_MAX || ref_n > win_n)
				continue;
			int prev_b = is_xn ? 1 : (int)(abits[0] ^ 1u);

			gfsk_conj_ref(abits, nb, prev_b, -1, sps_e, h_nom, g, rr, ri);
			int search_n = ref_n + 44 * sps_e;

			if (search_n > win_n)
				search_n = win_n;
			float prev_sc = best.score;

			cfo_correlate_ref(xr, xi, search_n, rr, ri, ref_n, step_o, 16,
					  sps_e, ref_n / 3, &best);
			if (best.score > prev_sc) {
				best_known_idx = ki;
				if (best.score >= 0.72f)
					break;
			}
		}
	}

	if (best_known_idx >= 0 && best.score >= 0.45f) {
		out->cfo_rad = init_cfo_rad + best.dw_rad / (double)dec;
		out->score = best.score;
		out->anchor_sample = lo + best.offset * dec;
		out->anchor_is_known = 1;

		/* Optional 4-point modulation-index check at the single locked offset (<2 us) so
		 * non-standard clone transmitters (h=0.25..0.46) get matched MLSE templates too. */
		static const float h_cand_fast[4] = { 0.26f, 0.32f, 0.38f, 0.45f };
		static const float h_cand_250k[4] = { 1.05f, 1.28f, 1.40f, 1.52f };
		const float *hc = (sps == 32) ? h_cand_250k : h_cand_fast;
		const struct esb_known_addr *ka = &known[best_known_idx];
		uint8_t abits[ESB_ADDR_MAX * 8];
		int alen = ka->addr_len;
		int nb = alen * 8;
		int ref_n = nb * sps_e;
		int is_xn = (ka->kind == ESB_XN297 || ka->kind == ESB_XN297_ENHANCED);

		for (int j = 0; j < alen; j++) {
			uint8_t byte = ka->addr[j];

			if (is_xn)
				byte ^= xn297_scramble[j];
			for (int bit = 0; bit < 8; bit++)
				abits[j * 8 + bit] = (uint8_t)((byte >> (7 - bit)) & 1u);
		}
		int prev_b = is_xn ? 1 : (int)(abits[0] ^ 1u);
		float best_hm = h_nom, best_mag = -1.0f;
		double dwr = best.dw_rad;

		for (int hi_i = 0; hi_i < 4; hi_i++) {
			gfsk_conj_ref(abits, nb, prev_b, -1, sps_e, hc[hi_i], g, rr, ri);
			double dcr = 1.0, dci = 0.0, dsr = cos(-dwr), dsi = sin(-dwr);
			double tr = 0.0, ti = 0.0;

			for (int m = 0; m < ref_n; m++) {
				double a = (double)xr[best.offset + m];
				double b = (double)xi[best.offset + m];
				double yr = a * (double)rr[m] - b * (double)ri[m];
				double yi = a * (double)ri[m] + b * (double)rr[m];

				tr += yr * dcr - yi * dci;
				ti += yr * dci + yi * dcr;
				double ncr = dcr * dsr - dci * dsi;

				dci = dcr * dsi + dci * dsr;
				dcr = ncr;
			}
			float mag = (float)hypot(tr, ti);
			/* Mild 3% prior preference for nominal nRF24 h while preserving clone h adaptation. */
			if (hi_i == 1)
				mag *= 1.03f;
			if (mag > best_mag) {
				best_mag = mag;
				best_hm = hc[hi_i];
			}
		}
		out->h_mod = best_hm;
		return 1;
	}

	/* 2. Preamble-only fallback (0xAA / 0x55 8-bit modulation-stripped coherent search). */
	static const uint8_t pre_pats[2][8] = {
		{ 1, 0, 1, 0, 1, 0, 1, 0 },
		{ 0, 1, 0, 1, 0, 1, 0, 1 },
	};
	int ref_n = 8 * sps_e;
	int search_n = ref_n + 24 * sps_e;

	if (search_n > win_n)
		search_n = win_n;
	best = (struct cfo_match_res){ .score = 0.0f, .dw_rad = 0.0, .offset = -1 };
	for (int pi = 0; pi < 2; pi++) {
		gfsk_conj_ref(pre_pats[pi], 8, pre_pats[pi][1], pre_pats[pi][0], sps_e, h_nom, g, rr, ri);
		cfo_correlate_ref(xr, xi, search_n, rr, ri, ref_n, 1, 8, sps_e, 3 * sps_e, &best);
	}
	if (best.score >= 0.55f) {
		out->cfo_rad = init_cfo_rad + best.dw_rad / (double)dec;
		out->score = best.score;
		out->anchor_sample = lo + best.offset * dec;
		out->anchor_is_known = 0;
		return 1;
	}
	return 0;
}

/* 4-State GFSK Viterbi MLSE with Per-Survivor Phase+Frequency Processing (PSP) and 2-step SOVA.
 * State s = (b_{k-1}, b_k) in {0..3}; transition (s, b_{k+1}) -> ns = ((s & 1) << 1) | b_{k+1}.
 * Sliding-window traceback of depth 32 requires only 640 B stack and zero heap allocations. */
int esb_demod_mlse4(const cf *iq, int nsamp, int act_first, int act_last, int sps,
		    double cfo_rad, float h_mod, int anchor_sample,
		    uint8_t *bits, float *llr, int max_bits, int *start_sample_out)
{
	enum { TB_DEPTH = 32, TB_MASK = TB_DEPTH - 1 };

	if (!iq || !bits || nsamp < 4 * sps || (sps != 4 && sps != 8 && sps != 32) || max_bits <= 0)
		return 0;

	if (h_mod <= 0.05f)
		h_mod = (sps == 32) ? 1.28f : 0.32f;

	int pad = 4 * sps;
	int lo = act_first > pad ? act_first - pad : 0;
	int hi = act_last + pad < nsamp ? act_last + pad : nsamp;

	if (hi - lo < 4 * sps) {
		lo = 0;
		hi = nsamp;
	}

	int s0 = lo;

	if (anchor_sample >= 0 && anchor_sample + sps <= hi) {
		if (anchor_sample >= lo)
			s0 = anchor_sample - ((anchor_sample - lo) / sps) * sps;
		else
			s0 = anchor_sample;
	} else {
		/* Click-free complex differential eye-opening phase search across 0..sps-1. */
		float metric[MAX_SPS] = { 0 };
		int search_hi = lo + 128 * sps;

		if (search_hi > hi - 1)
			search_hi = hi - 1;
		float dr_c = cosf((float)(-cfo_rad)), di_c = sinf((float)(-cfo_rad));
		int phase = 0;

		for (int start = lo; start + sps <= search_hi; start++) {
			float zr = 0.0f, zi = 0.0f;

			for (int j = 0; j < sps; j++) {
				float ar = crealf(iq[start + j + 1]), ai = cimagf(iq[start + j + 1]);
				float pr = crealf(iq[start + j]), pi_v = cimagf(iq[start + j]);
				float re = ar * pr + ai * pi_v;
				float im = ai * pr - ar * pi_v;

				zr += re * dr_c - im * di_c;
				zi += re * di_c + im * dr_c;
			}
			(void)zr;
			metric[phase] += fabsf(zi);
			if (++phase == sps)
				phase = 0;
		}
		int best_p = 0;

		for (int p = 1; p < sps; p++)
			if (metric[p] > metric[best_p])
				best_p = p;
		s0 = lo + best_p;
	}

	if (start_sample_out)
		*start_sample_out = s0;

	int n_syms = (hi - s0) / sps;

	if (n_syms > max_bits)
		n_syms = max_bits;
	if (n_syms < 4)
		return 0;

	/* Precompute exact BT=0.5 3-symbol phase templates for triples 0..3 (4..7 are conjugates). */
	float g[3 * MAX_SPS];
	float tpl_r[4][MAX_SPS], tpl_i[4][MAX_SPS];
	float end_r[8], end_i[8];

	gfsk_pulse_bt05(sps, g);
	const float dev = (float)(M_PI * (double)h_mod / (double)sps);
	const float inv_sps = 1.0f / (float)sps;
	const float *g_next = g;
	const float *g_cur = g + sps;
	const float *g_prev = g + 2 * sps;

	for (int trip = 0; trip < 4; trip++) {
		float bp = (trip & 4) ? 1.0f : -1.0f;
		float bc = (trip & 2) ? 1.0f : -1.0f;
		float bn = (trip & 1) ? 1.0f : -1.0f;
		float ph = 0.0f;

		for (int j = 0; j < sps; j++) {
			tpl_r[trip][j] = cosf(ph) * inv_sps;
			tpl_i[trip][j] = -sinf(ph) * inv_sps;
			ph += dev * (bp * g_prev[j] + bc * g_cur[j] + bn * g_next[j]);
		}
		float er = cosf(ph), ei = sinf(ph);

		end_r[trip] = er;
		end_i[trip] = ei;
		end_r[7 - trip] = er;
		end_i[7 - trip] = -ei;
	}

	/* Per-survivor Viterbi state + 32-symbol sliding traceback buffer (640 B on stack). */
	float pm[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
	float ph_r[4] = { 1.0f, 1.0f, 1.0f, 1.0f };
	float ph_i[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
	float dw_st[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
	uint8_t tb[TB_DEPTH][4];
	float mg[TB_DEPTH][4];
	const float alpha = (anchor_sample >= 0) ? 0.22f : 0.24f;
	const float beta_freq = (anchor_sample >= 0) ? 0.008f : 0.015f;

	/* Seed initial carrier phase from first active symbol so PSP locks immediately on bit 0. */
	{
		float sr0 = 0.0f, si0 = 0.0f;

		for (int j = 0; j < sps; j++) {
			sr0 += crealf(iq[s0 + j]);
			si0 += cimagf(iq[s0 + j]);
		}
		float m0 = hypotf(sr0, si0);

		if (m0 > 1e-9f) {
			float pr0 = sr0 / m0, pi0 = si0 / m0;

			for (int s = 0; s < 4; s++) {
				ph_r[s] = pr0;
				ph_i[s] = pi0;
			}
		}
	}

	double rot_sr = cos(-cfo_rad), rot_si = sin(-cfo_rad);
	double rot_cr = 1.0, rot_ci = 0.0;

	for (int k = 0; k < n_syms; k++) {
		float sr[MAX_SPS], si[MAX_SPS];
		int base = s0 + k * sps;

		for (int j = 0; j < sps; j++) {
			double a = (double)crealf(iq[base + j]);
			double b = (double)cimagf(iq[base + j]);

			sr[j] = (float)(a * rot_cr - b * rot_ci);
			si[j] = (float)(a * rot_ci + b * rot_cr);
			double ncr = rot_cr * rot_sr - rot_ci * rot_si;

			rot_ci = rot_cr * rot_si + rot_ci * rot_sr;
			rot_cr = ncr;
		}
		if ((k & 63) == 63) {
			double rn = hypot(rot_cr, rot_ci);

			if (rn > 1e-12) {
				rot_cr /= rn;
				rot_ci /= rn;
			}
		}

		/* Compute all 8 complex matched correlations using conjugate symmetry (4 loops). */
		float c_r[8], c_i[8];

		for (int trip = 0; trip < 4; trip++) {
			float ur = 0.0f, ui = 0.0f, vr = 0.0f, vi = 0.0f;
			const float *tr = tpl_r[trip];
			const float *ti = tpl_i[trip];

			for (int j = 0; j < sps; j++) {
				ur += sr[j] * tr[j];
				ui += si[j] * tr[j];
				vr += sr[j] * ti[j];
				vi += si[j] * ti[j];
			}
			c_r[trip] = ur - vi;
			c_i[trip] = ui + vr;
			c_r[7 - trip] = ur + vi;
			c_i[7 - trip] = ui - vr;
		}

		float new_pm[4] = { -1e30f, -1e30f, -1e30f, -1e30f };
		float alt_pm[4] = { -1e30f, -1e30f, -1e30f, -1e30f };
		float new_phr[4] = { 1.0f, 1.0f, 1.0f, 1.0f };
		float new_phi[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
		float new_dw[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
		int win_s[4] = { 0, 0, 0, 0 };
		int win_trip[4] = { 0, 0, 0, 0 };
		int slot = k & TB_MASK;

		for (int s = 0; s < 4; s++) {
			float spr = ph_r[s], spi = ph_i[s];

			for (int bn = 0; bn < 2; bn++) {
				int trip = (s << 1) | bn;
				int ns = trip & 3;
				float bm = c_r[trip] * spr + c_i[trip] * spi;
				float cand = pm[s] + bm;

				if (cand > new_pm[ns]) {
					alt_pm[ns] = new_pm[ns];
					new_pm[ns] = cand;
					win_s[ns] = s;
					win_trip[ns] = trip;
				} else if (cand > alt_pm[ns]) {
					alt_pm[ns] = cand;
				}
			}
		}

		float pm_max = new_pm[0];

		for (int ns = 1; ns < 4; ns++)
			if (new_pm[ns] > pm_max)
				pm_max = new_pm[ns];

		/* Update Per-Survivor carrier phase + residual frequency ONLY for the 4 winners. */
		for (int ns = 0; ns < 4; ns++) {
			int s = win_s[ns];
			int trip = win_trip[ns];
			float spr = ph_r[s], spi = ph_i[s];
			float cr_v = c_r[trip], ci_v = c_i[trip];
			float dot_re = cr_v * spr + ci_v * spi;
			float dot_im = ci_v * spr - cr_v * spi;
			float err = fast_atan2f(dot_im, dot_re);
			float ndw = 0.98f * dw_st[s] + beta_freq * err;

			if (ndw > 0.35f)
				ndw = 0.35f;
			else if (ndw < -0.35f)
				ndw = -0.35f;
			float dphi = alpha * err + ndw;
			float dr = cosf(dphi), di = sinf(dphi);
			float er = spr * dr - spi * di;
			float ei = spr * di + spi * dr;
			float nr = er * end_r[trip] - ei * end_i[trip];
			float ni = er * end_i[trip] + ei * end_r[trip];

			if ((k & 31) == 31) {
				float nm = hypotf(nr, ni);

				if (nm > 1e-9f) {
					nr /= nm;
					ni /= nm;
				}
			}
			new_phr[ns] = nr;
			new_phi[ns] = ni;
			new_dw[ns] = ndw;
			tb[slot][ns] = (uint8_t)s;
			mg[slot][ns] = new_pm[ns] - alt_pm[ns];
			pm[ns] = new_pm[ns] - pm_max;
		}
		for (int ns = 0; ns < 4; ns++) {
			ph_r[ns] = new_phr[ns];
			ph_i[ns] = new_phi[ns];
			dw_st[ns] = new_dw[ns];
		}

		if (k >= TB_DEPTH - 1) {
			int st = 0;

			for (int s = 1; s < 4; s++)
				if (pm[s] > pm[st])
					st = s;
			float m1 = 1e30f, m2 = 1e30f;

			for (int d = 0; d < TB_DEPTH - 1; d++) {
				m2 = m1;
				m1 = mg[(k - d) & TB_MASK][st];
				st = tb[(k - d) & TB_MASK][st];
			}
			int emit_k = k - (TB_DEPTH - 1);
			uint8_t b = (uint8_t)((st >> 1) & 1);

			bits[emit_k] = b;
			if (llr) {
				float rel = m1 < m2 ? m1 : m2;

				llr[emit_k] = b ? rel : -rel;
			}
		}
	}

	/* Flush final min(TB_DEPTH - 1, n_syms) symbols from winning end state. */
	int st = 0;

	for (int s = 1; s < 4; s++)
		if (pm[s] > pm[st])
			st = s;
	int tail = n_syms < (TB_DEPTH - 1) ? n_syms : (TB_DEPTH - 1);
	float m1 = mg[(n_syms - 1) & TB_MASK][st];
	float m2 = m1;

	for (int d = 0; d < tail; d++) {
		int idx = n_syms - 1 - d;
		uint8_t b = (uint8_t)((st >> 1) & 1);

		bits[idx] = b;
		if (llr) {
			float rel = m1 < m2 ? m1 : m2;

			llr[idx] = b ? rel : -rel;
		}
		m2 = m1;
		m1 = mg[idx & TB_MASK][st];
		st = tb[idx & TB_MASK][st];
	}
	return n_syms;
}

/* ---- Selective Baseband GFSK Successive Interference Cancellation (SIC) ---------------------- */

/* Fractional-delay BT=0.5 3-symbol Gaussian frequency pulse evaluated at sample offsets
 * shifted by `frac` in [0, 1), normalized so steady +1 yields unit mean frequency per sample. */
static void gfsk_pulse_bt05_shifted(int sps, float frac, float *g)
{
	const float k_erf = 2.66822313f;	/* sqrt(2) * pi * BT / sqrt(ln 2) for BT = 0.5 */
	const float half_n = 0.5f * (float)(3 * sps - 1);
	const float inv_sps = 1.0f / (float)sps;

	for (int i = 0; i < 3 * sps; i++) {
		float t = ((float)i - half_n - frac) * inv_sps;

		g[i] = 0.5f * (fast_erff(k_erf * (t + 0.5f)) - fast_erff(k_erf * (t - 0.5f)));
	}
	float sum = 0.0f;

	for (int j = 0; j < sps; j++)
		sum += g[j] + g[j + sps] + g[j + 2 * sps];
	float norm = sum > 1e-9f ? ((float)sps / sum) : 1.0f;

	for (int i = 0; i < 3 * sps; i++)
		g[i] *= norm;
}

/* Streaming evaluation of candidate (tau, h_mod, cfo_rad) against iq[0..nsamp-1] with zero
 * large stack arrays (< 1.5 KiB). Returns normalized coherent correlation magnitude in [0, 1],
 * optional non-coherent 16-subblock score `nc_score_out` (immune to +-60 kHz coarse CFO error),
 * optimal complex amplitude (amp_r, amp_i), and fine CFO update `dw_est`. */
static double sic_eval_candidate(const cf *iq, int nsamp, const uint8_t *bits, int nbits,
				 int sps, double tau, double h_mod, double cfo_rad,
				 double *amp_r, double *amp_i, double *dw_est,
				 double *sig_energy_out, double *nc_score_out)
{
	enum { N_SUB = 16 };
	float g[3 * 32];
	int i_tau = (int)floor(tau);
	float frac = (float)(tau - (double)i_tau);

	if (frac < 0.0f) {
		frac += 1.0f;
		i_tau--;
	}
	gfsk_pulse_bt05_shifted(sps, frac, g);

	const float *g_next = g;
	const float *g_cur = g + sps;
	const float *g_prev = g + 2 * sps;
	const double dev = M_PI * h_mod / (double)sps;
	const int total_l = nbits * sps;
	const int sub_len = total_l / N_SUB;
	double sub_r[N_SUB] = { 0 }, sub_i[N_SUB] = { 0 };
	double dot_r = 0.0, dot_i = 0.0, en = 0.0;
	int used = 0;
	double ph = 0.0;

	for (int k = 0; k < nbits; k++) {
		double bp = (k > 0) ? (bits[k - 1] ? 1.0 : -1.0) : 0.0;
		double bc = bits[k] ? 1.0 : -1.0;
		double bn = (k + 1 < nbits) ? (bits[k + 1] ? 1.0 : -1.0) : 0.0;
		int base = k * sps;

		for (int j = 0; j < sps; j++) {
			int m = base + j;
			int idx = i_tau + m;

			if (idx >= 0 && idx < nsamp) {
				double c = cos(ph);
				double s = sin(ph);
				double xr = (double)crealf(iq[idx]);
				double xi = (double)cimagf(iq[idx]);
				/* z = iq * conj(exp(j*ph)) */
				double zr = xr * c + xi * s;
				double zi = xi * c - xr * s;

				dot_r += zr;
				dot_i += zi;
				en += xr * xr + xi * xi;
				used++;
				if (sub_len >= 4) {
					int sb = m / sub_len;

					if (sb >= N_SUB)
						sb = N_SUB - 1;
					sub_r[sb] += zr;
					sub_i[sb] += zi;
				}
			}
			ph += dev * (bp * (double)g_prev[j] + bc * (double)g_cur[j] + bn * (double)g_next[j]) +
			      cfo_rad;
		}
	}

	if (sig_energy_out)
		*sig_energy_out = en;
	if (used < 32 || en <= 1e-18) {
		if (amp_r)
			*amp_r = 0.0;
		if (amp_i)
			*amp_i = 0.0;
		if (dw_est)
			*dw_est = 0.0;
		if (nc_score_out)
			*nc_score_out = 0.0;
		return 0.0;
	}
	double denom = sqrt((double)used * en);

	if (amp_r)
		*amp_r = dot_r / (double)used;
	if (amp_i)
		*amp_i = dot_i / (double)used;
	if (nc_score_out) {
		if (sub_len >= 4) {
			double nc_sum = 0.0;

			for (int b = 0; b < N_SUB; b++)
				nc_sum += hypot(sub_r[b], sub_i[b]);
			*nc_score_out = nc_sum / denom;
		} else {
			*nc_score_out = hypot(dot_r, dot_i) / denom;
		}
	}
	if (dw_est) {
		double ac_r = 0.0, ac_i = 0.0;

		if (sub_len >= 4) {
			for (int b = 0; b + 1 < N_SUB; b++) {
				ac_r += sub_r[b + 1] * sub_r[b] + sub_i[b + 1] * sub_i[b];
				ac_i += sub_i[b + 1] * sub_r[b] - sub_r[b + 1] * sub_i[b];
			}
		}
		*dw_est = (ac_r * ac_r + ac_i * ac_i > 1e-24 && sub_len >= 4)
				  ? (atan2(ac_i, ac_r) / (double)sub_len)
				  : 0.0;
	}
	return hypot(dot_r, dot_i) / denom;
}

int esb_demod_gfsk_sic(const cf *iq, int nsamp, const struct esb_packet *pkt, int sps,
		       int approx_start_sample, double init_cfo_rad,
		       cf *out, struct esb_sic_info *info)
{
	if (info)
		memset(info, 0, sizeof(*info));
	if (!iq || !out || !pkt || nsamp < 64)
		return 0;
	if (sps != 4 && sps != 8 && sps != 32)
		return 0;

	uint8_t air_bits[420];
	int nbits = esb_packet_to_air_bits(pkt, air_bits, (int)sizeof(air_bits));

	if (nbits < 48)
		return 0;

	double h_nom = (sps == 32) ? 1.28 : 0.32;
	double h_min = (sps == 32) ? 0.90 : 0.20;
	double h_max = (sps == 32) ? 1.65 : 0.65;

	/* Coarse timing search around approx_start_sample (+-3 symbols) using non-coherent
	 * 16-subblock correlation so coarse CFO errors up to +-60 kHz never suppress detection. */
	int search_rad = 3 * sps;
	int t_lo = approx_start_sample - search_rad;
	int t_hi = approx_start_sample + search_rad;

	if (t_lo < -2 * sps)
		t_lo = -2 * sps;
	if (t_hi > nsamp - 32 * sps)
		t_hi = nsamp - 32 * sps;
	if (t_lo > t_hi)
		return 0;

	double step_t = (sps == 4) ? 0.5 : (sps == 8 ? 1.0 : 2.0);
	double best_tau = (double)approx_start_sample;
	double best_h = h_nom;
	double best_cfo = init_cfo_rad;
	double best_nc = -1.0;
	double init_dw = 0.0;

	for (double t = (double)t_lo; t <= (double)t_hi; t += step_t) {
		double dw = 0.0, nc = 0.0;

		(void)sic_eval_candidate(iq, nsamp, air_bits, nbits, sps, t, best_h, best_cfo,
					 NULL, NULL, &dw, NULL, &nc);
		if (nc > best_nc) {
			best_nc = nc;
			best_tau = t;
			init_dw = dw;
		}
	}
	if (best_nc < 0.45)
		return 0;
	if (fabs(init_dw) < 0.15)
		best_cfo += init_dw;

	/* Iterative fine CFO + fractional timing + modulation index coordinate refinement. */
	double d_tau = step_t;
	double d_h = (sps == 32) ? 0.08 : 0.04;
	double d_cfo = 0.002;
	double best_sc = 0.0;

	for (int iter = 0; iter < 7; iter++) {
		double dw = 0.0;

		best_sc = sic_eval_candidate(iq, nsamp, air_bits, nbits, sps, best_tau, best_h, best_cfo,
					     NULL, NULL, &dw, NULL, NULL);
		if (fabs(dw) > 1e-7 && fabs(dw) < 0.10) {
			double cand_cfo = best_cfo + dw;
			double sc2 = sic_eval_candidate(iq, nsamp, air_bits, nbits, sps, best_tau, best_h, cand_cfo,
							NULL, NULL, NULL, NULL, NULL);

			if (sc2 >= best_sc) {
				best_cfo = cand_cfo;
				best_sc = sc2;
			}
		}
		for (int sgn = -1; sgn <= 1; sgn += 2) {
			double c_try = best_cfo + (double)sgn * d_cfo;
			double sc2 = sic_eval_candidate(iq, nsamp, air_bits, nbits, sps, best_tau, best_h, c_try,
							NULL, NULL, NULL, NULL, NULL);

			if (sc2 > best_sc) {
				best_sc = sc2;
				best_cfo = c_try;
			}
		}

		for (int sgn = -1; sgn <= 1; sgn += 2) {
			double t_try = best_tau + (double)sgn * d_tau;
			double sc2 = sic_eval_candidate(iq, nsamp, air_bits, nbits, sps, t_try, best_h, best_cfo,
							NULL, NULL, NULL, NULL, NULL);

			if (sc2 > best_sc) {
				best_sc = sc2;
				best_tau = t_try;
			}
		}
		for (int sgn = -1; sgn <= 1; sgn += 2) {
			double h_try = best_h + (double)sgn * d_h;

			if (h_try < h_min || h_try > h_max)
				continue;
			double sc2 = sic_eval_candidate(iq, nsamp, air_bits, nbits, sps, best_tau, h_try, best_cfo,
							NULL, NULL, NULL, NULL, NULL);

			if (sc2 > best_sc) {
				best_sc = sc2;
				best_h = h_try;
			}
		}
		d_tau *= 0.5;
		d_h *= 0.5;
		d_cfo *= 0.5;
	}

	/* Final CFO micro-polish & complex amplitude projection. */
	double amp_r = 0.0, amp_i = 0.0, dw = 0.0, en_before = 0.0;

	best_sc = sic_eval_candidate(iq, nsamp, air_bits, nbits, sps, best_tau, best_h, best_cfo,
				     &amp_r, &amp_i, &dw, &en_before, NULL);
	if (fabs(dw) > 1e-8 && fabs(dw) < 0.02) {
		double cand_cfo = best_cfo + dw;
		double ar2 = 0.0, ai2 = 0.0, en2 = 0.0;
		double sc2 = sic_eval_candidate(iq, nsamp, air_bits, nbits, sps, best_tau, best_h, cand_cfo,
						&ar2, &ai2, NULL, &en2, NULL);

		if (sc2 >= best_sc) {
			best_cfo = cand_cfo;
			best_sc = sc2;
			amp_r = ar2;
			amp_i = ai2;
			en_before = en2;
		}
	}

	/* Require >= 6 dB interference energy reduction (score^2 >= 0.75 -> residual <= 0.25). */
	if (best_sc < 0.866 || en_before <= 1e-18)
		return 0;

	if (out != iq)
		memcpy(out, iq, (size_t)nsamp * sizeof(cf));

	float g[3 * 32];
	int i_tau = (int)floor(best_tau);
	float frac = (float)(best_tau - (double)i_tau);

	if (frac < 0.0f) {
		frac += 1.0f;
		i_tau--;
	}
	gfsk_pulse_bt05_shifted(sps, frac, g);

	const float *g_next = g;
	const float *g_cur = g + sps;
	const float *g_prev = g + 2 * sps;
	const double dev = M_PI * best_h / (double)sps;
	double ph = 0.0;
	double en_after = 0.0;

	for (int k = 0; k < nbits; k++) {
		double bp = (k > 0) ? (air_bits[k - 1] ? 1.0 : -1.0) : 0.0;
		double bc = air_bits[k] ? 1.0 : -1.0;
		double bn = (k + 1 < nbits) ? (air_bits[k + 1] ? 1.0 : -1.0) : 0.0;
		int base = k * sps;

		for (int j = 0; j < sps; j++) {
			int idx = i_tau + base + j;

			if (idx >= 0 && idx < nsamp) {
				double c = cos(ph);
				double s = sin(ph);
				double sr = amp_r * c - amp_i * s;
				double si = amp_r * s + amp_i * c;
				double rr = (double)crealf(out[idx]) - sr;
				double ri = (double)cimagf(out[idx]) - si;

				out[idx] = (float)rr + I * (float)ri;
				en_after += rr * rr + ri * ri;
			}
			ph += dev * (bp * (double)g_prev[j] + bc * (double)g_cur[j] + bn * (double)g_next[j]) +
			      best_cfo;
		}
	}

	if (en_after >= en_before * 0.25) {
		/* Safety rollback if subtraction failed to achieve >= 6 dB cancellation. */
		if (out != iq)
			memcpy(out, iq, (size_t)nsamp * sizeof(cf));
		return 0;
	}
	if (info) {
		info->cancel_db = (float)(10.0 * log10(en_before / (en_after > 1e-18 ? en_after : 1e-18)));
		info->cfo_rad = best_cfo;
		info->h_mod = (float)best_h;
		info->tau = best_tau;
		info->applied = 1;
	}
	return 1;
}
