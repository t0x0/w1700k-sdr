// SPDX-License-Identifier: MIT
/* Streaming 40->20 Msps half-band decimator + 802.11 OFDM L-STF/L-LTF dual-RX CSI extractor
 * and fast MAC header (TA) decoder for w1700k-radard (radar.h).
 *
 * Uses exact IEEE 802.11a/g/n/ac/ax/be Legacy L-LTF (52 subcarriers, k = -26..-1, +1..+26)
 * extracted synchronously at identical sample offset and CFO across RX0 and RX1 so common
 * LO phase, SFO slope, and timing jitter cancel completely in H1 * conj(H0).
 */
#include <math.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif

#include "ddc_taps.h"
#include "kiss_fft.h"
#include "radar.h"
#include "viterbi.h"

#define TWO_PI          6.283185307179586
#define N_FFT           64
#define SYM_LEN         80
#define STF_LEN         160
#define BACKOFF         3
#define FULL_SCALE_PWR  (8192.0 * 8192.0)

/* 20 Msps sliding buffer (~205 us): enough for STF + LTF + L-SIG + 10 legacy OFDM symbols. */
#define BUF_CAP         4096
#define BUF_NEED_TAIL   1200	/* Samples needed past plateau start to decode L-SIG + MAC TA */
#define HB_SIDE         DDC_HB_WIDE_SIDE	/* 4 side taps -> 15-tap HB (3x faster; symmetric rolloff cancels in H1/H0) */
#define HB_HIST         (2 * HB_SIDE)		/* 8 even/odd history samples */

/* Legacy L-LTF sequence, subcarriers -26..+26 (IEEE 802.11-2020 17.3.3). */
static const int8_t ltf_seq[53] = {
	1, 1, -1, -1, 1, 1, -1, 1, -1, 1, 1, 1, 1, 1, 1, -1, -1, 1, 1, -1, 1, -1, 1, 1, 1, 1,
	0, 1, -1, -1, 1, 1, -1, 1, -1, 1, -1, -1, -1, -1, -1, 1, 1, -1, -1, 1, -1, 1, -1, 1, 1, 1, 1,
};
static const int8_t pilot_k[4] = { -21, -7, 7, 21 };
static const int8_t pilot_base[4] = { 1, 1, 1, -1 };

struct ofdm_rate {
	uint8_t n_bpsc, num, den;
	uint16_t r500;
};

static const struct ofdm_rate lsig_rates[16] = {
	[0xb] = { 1, 1, 2, 12 }, [0xf] = { 1, 3, 4, 18 }, [0xa] = { 2, 1, 2, 24 }, [0xe] = { 2, 3, 4, 36 },
	[0x9] = { 4, 1, 2, 48 }, [0xd] = { 4, 3, 4, 72 }, [0x8] = { 6, 2, 3, 96 }, [0xc] = { 6, 3, 4, 108 },
};

/* Streaming /2 half-band state for one complex path (40 Msps -> 20 Msps). */
struct hb_decim {
	float ev_re[HB_HIST + 1024];
	float ev_im[HB_HIST + 1024];
	float od_re[HB_HIST + 1024];
	float od_im[HB_HIST + 1024];
};

struct radar_csi {
	int dual_rx;
	double fs_in_hz;
	radar_csi_fn cb;
	void *cb_ctx;

	/* DC offset tracker for raw 14-bit ADC stream. */
	float dc0_i, dc0_q, dc1_i, dc1_q;
	int dc_primed;

	/* 40->20 Msps half-band decimators. */
	struct hb_decim hb0, hb1;
	radar_cf dec0[1024], dec1[1024];

	/* 20 Msps sliding complex ring/buffer. */
	radar_cf x0[BUF_CAP];
	radar_cf x1[BUF_CAP];
	int len;			/* Valid samples currently in x0/x1[0..len-1] */
	int64_t base_sample;		/* Absolute 20 Msps sample index of x0[0] */
	double base_t_s;		/* Timestamp (s) corresponding to base_sample */
	int64_t scan_at;		/* Absolute 20 Msps index of Schmidl-Cox cursor */
	int64_t next_detect;		/* Earliest absolute sample to accept next trigger */

	/* Schmidl-Cox 16-sample lag sliding sums (window = 48 samples). */
	int sc_run;			/* Consecutive samples above correlation threshold */
	int64_t sc_start;		/* Plateau start (absolute sample index) */
	double sc_best_metric;
	radar_cf sc_best_acorr;
	int sc_use_path1;
	int sc_pending;			/* 1 = waiting for tail samples after plateau */
	float noise_pwr;
	float slice_noise_p0;		/* Per-path raw-slice noise floor for quiet-slice gating */
	float slice_noise_p1;
	int slice_hang;			/* Hangover slices after an active burst */

	/* OFDM L-LTF & Viterbi tables. */
	kiss_fft_cfg fft64;
	radar_cf ltf_time[N_FFT];	/* Conjugated time-domain L-LTF (64 samples) */
	float ltf_energy;
	int8_t ltf_bin[N_FFT];
	int8_t polarity[127];
	uint8_t data_bin[48];
	uint16_t *deint[7];		/* Deinterleaver maps for n_bpsc = 1,2,4,6 */
	struct viterbi *vit;
	/* Single-threaded MAC-header Viterbi scratch (keeps process_candidate stack < 16 KiB). */
	int8_t dec_coded[9 * 48 * 6];
	int8_t dec_dep[2 * 9 * 48 * 6];
	uint8_t dec_dbits[9 * 48 * 6];

	/* Atomic counters for telemetry + auto-gain. */
	_Atomic uint64_t triggers, ltf_ok, mac_decoded, csi_obs;
	_Atomic int peak_adc, clip_looks;
};

/* ---- Wi-Fi channel frequency helpers ---------------------------------------------------------- */

int radar_channel_valid(int band, int channel)
{
	if (band == 0)
		return channel >= 1 && channel <= 14;
	if (band == 1)
		return channel >= 32 && channel <= 177;
	if (band == 2)
		return channel >= 1 && channel <= 233;
	return 0;
}

double radar_channel_freq_mhz(int band, int channel)
{
	if (band == 0) {
		if (channel == 14)
			return 2484.0;
		if (channel >= 1 && channel <= 13)
			return 2407.0 + 5.0 * (double)channel;
		return 2437.0;
	}
	if (band == 1) {
		if (channel >= 32 && channel <= 177)
			return 5000.0 + 5.0 * (double)channel;
		return 5180.0;
	}
	if (band == 2) {
		if (channel >= 1 && channel <= 233)
			return 5950.0 + 5.0 * (double)channel;
		return 6135.0;
	}
	return 5180.0;
}

int radar_default_channel(int band)
{
	if (band == 0)
		return 6;
	if (band == 1)
		return 36;
	return 37;
}

/* ---- OFDM helpers ----------------------------------------------------------------------------- */

static inline int bin_of(int k)
{
	return k & (N_FFT - 1);
}

static uint16_t *make_deint(int n_bpsc)
{
	int n = 48 * n_bpsc;
	int s = n_bpsc / 2 > 1 ? n_bpsc / 2 : 1;
	int n_row = n / 16;
	uint16_t *map = malloc((size_t)n * sizeof(*map));

	if (!map)
		return NULL;
	for (int k = 0; k < n; k++) {
		int i = n_row * (k % 16) + k / 16;

		map[k] = (uint16_t)(s * (i / s) + (i + n - 16 * i / n) % s);
	}
	return map;
}

static inline int8_t clamp_i8(float v)
{
	if (v > 127.0f)
		return 127;
	if (v < -127.0f)
		return -127;
	return (int8_t)lrintf(v);
}

static void symbol_fft_one(const struct radar_csi *c, const radar_cf *buf, int pos,
			   double cfo_hz, int64_t ref_off, radar_cf *out)
{
	kiss_fft_cpx in[N_FFT], y[N_FFT];
	double phase = -TWO_PI * fmod(cfo_hz * (double)ref_off / RADAR_OFDM_FS_HZ, 1.0);
	double step = -TWO_PI * cfo_hz / RADAR_OFDM_FS_HZ;
	float wr = (float)cos(phase), wi = (float)sin(phase);
	float dwr = (float)cos(step), dwi = (float)sin(step);

	for (int i = 0; i < N_FFT; i++) {
		float xr = crealf(buf[pos + i]), xi = cimagf(buf[pos + i]);

		in[i].r = xr * wr - xi * wi;
		in[i].i = xr * wi + xi * wr;
		float nwr = wr * dwr - wi * dwi;
		float nwi = wr * dwi + wi * dwr;

		wr = nwr;
		wi = nwi;
	}
	kiss_fft(c->fft64, in, y);
	for (int k = 0; k < N_FFT; k++)
		out[k] = y[k].r + I * y[k].i;
}

static float demap_symbol(const struct radar_csi *c, const radar_cf *y, const radar_cf *h,
			  const float *h2, float inv_n0, int pilot_idx, int n_bpsc, int q_axis, int8_t *out)
{
	static const float dist[7] = { 0, 1.0f, 0.70710678f, 0, 0.31622777f, 0, 0.15430335f };
	float d = dist[n_bpsc], g = 8.0f * d * inv_n0, on_i = 0.0f, on_q = 0.0f;
	int8_t raw[48 * 6];
	radar_cf cpe = 0;
	int pol = c->polarity[pilot_idx % 127];
	int half = n_bpsc / 2;

	for (int p = 0; p < 4; p++) {
		int b = bin_of(pilot_k[p]);

		cpe += y[b] * conjf(h[b]) * (float)(pilot_base[p] * pol);
	}
	float cm = cabsf(cpe);

	cpe = cm > 1e-12f ? conjf(cpe) / cm : 1.0f;
	for (int ci = 0; ci < 48; ci++) {
		int b = c->data_bin[ci];
		radar_cf v = y[b] * conjf(h[b]) * cpe;
		float a = h2[b], vi = crealf(v), vq = cimagf(v);
		int8_t *r = raw + ci * n_bpsc;

		on_i += vi * vi;
		on_q += vq * vq;
		if (n_bpsc == 1) {
			r[0] = clamp_i8(g * (q_axis ? vq : vi));
			continue;
		}
		for (int axis = 0; axis < 2; axis++) {
			float u = axis ? vq : vi, m = fabsf(u);

			r[0] = clamp_i8(g * u);
			if (half == 2) {
				r[1] = clamp_i8(g * (2.0f * d * a - m));
			} else if (half == 3) {
				r[1] = clamp_i8(g * (4.0f * d * a - m));
				r[2] = clamp_i8(g * (2.0f * d * a - fabsf(m - 4.0f * d * a)));
			}
			r += half;
		}
	}
	const uint16_t *map = c->deint[n_bpsc];

	for (int k = 0; k < 48 * n_bpsc; k++)
		out[k] = raw[map[k]];
	return on_i + on_q > 0.0f ? (on_q - on_i) / (on_q + on_i) : 0.0f;
}

static void depuncture_bits(const int8_t *coded, int nbits, int num, int den, int8_t *out)
{
	if (den == 2) {
		memcpy(out, coded, (size_t)(2 * nbits));
		return;
	}
	static const uint8_t keep23[4] = { 1, 1, 1, 0 };
	static const uint8_t keep34[6] = { 1, 1, 1, 0, 0, 1 };
	const uint8_t *keep = den == 3 ? keep23 : keep34;
	int period = 2 * num, at = 0, p = 0;

	for (int i = 0; i < 2 * nbits; i++) {
		out[i] = keep[p] ? coded[at++] : 0;
		if (++p == period)
			p = 0;
	}
}

/* Descramble IEEE 802.11 SERVICE + MAC header; returns 1 only if all 9 reserved SERVICE zero bits
 * (bits 7..15) descramble to 0 (rejects 511/512 corrupted or non-legacy false MAC decodes). */
static int descramble_hdr(const uint8_t *bits, int nbytes, uint8_t *out)
{
	uint32_t reg = ((uint32_t)(bits[0] & 1u) << 6) | ((uint32_t)(bits[1] & 1u) << 5) |
		       ((uint32_t)(bits[2] & 1u) << 4) | ((uint32_t)(bits[3] & 1u) << 3) |
		       ((uint32_t)(bits[4] & 1u) << 2) | ((uint32_t)(bits[5] & 1u) << 1) |
		       (uint32_t)(bits[6] & 1u);

	if (reg == 0)
		return 0;
	int svc_err = 0;

	for (int i = 7; i < 16; i++) {
		uint32_t s = ((reg >> 3) ^ (reg >> 6)) & 1u;

		reg = ((reg << 1) | s) & 0x7fu;
		svc_err += (int)((bits[i] ^ s) & 1u);
	}
	if (svc_err != 0)
		return 0;
	for (int byte = 0; byte < nbytes; byte++) {
		const uint8_t *b = bits + 16 + byte * 8;
		uint8_t oct = 0;

		for (int bit = 0; bit < 8; bit++) {
			uint32_t s = ((reg >> 3) ^ (reg >> 6)) & 1u;

			reg = ((reg << 1) | s) & 0x7fu;
			oct |= (uint8_t)(((b[bit] ^ s) & 1u) << bit);
		}
		out[byte] = oct;
	}
	return 1;
}

static unsigned int bitfield_u(const uint8_t *bits, int from, int count)
{
	unsigned int v = 0;

	for (int i = 0; i < count; i++)
		v |= (unsigned int)(bits[from + i] & 1u) << i;
	return v;
}

static int mac_is_plausible_ta(const uint8_t ta[6])
{
	if (ta[0] & 1u)		/* Multicast/broadcast TA is invalid in 802.11 */
		return 0;
	int all0 = 1, allf = 1;

	for (int i = 0; i < 6; i++) {
		if (ta[i] != 0x00)
			all0 = 0;
		if (ta[i] != 0xff)
			allf = 0;
	}
	return !all0 && !allf;
}

static float pwr_to_dbfs(double pwr)
{
	if (pwr <= 1e-12)
		return -120.0f;
	return (float)(10.0 * log10(pwr / FULL_SCALE_PWR));
}

/* ---- Core OFDM L-LTF CSI + L-SIG + MAC Header Extractor --------------------------------------- */

static int64_t process_candidate(struct radar_csi *c, int64_t plateau, radar_cf acorr, int use_path1)
{
	const radar_cf *xp = (c->dual_rx && use_path1) ? c->x1 : c->x0;
	/* acorr = sum x[n] * conj(x[n - 16]) has phase +2*pi*cfo*16/fs. */
	double coarse = (double)cargf(acorr) * RADAR_OFDM_FS_HZ / (TWO_PI * 16.0);
	int64_t w0_abs = plateau + STF_LEN + 32 - 24;
	int w0 = (int)(w0_abs - c->base_sample);
	const int span = 2 * N_FFT;

	if (w0 < 8 || w0 + span + N_FFT >= c->len)
		return plateau + STF_LEN / 2;

	/* 1. Matched-filter L-LTF search across 128-sample window around STF end. */
	float ref_re[N_FFT], ref_im[N_FFT];
	double step = -TWO_PI * coarse / RADAR_OFDM_FS_HZ;
	radar_cf dw = (float)cos(step) + I * (float)sin(step), w = 1.0f;

	for (int i = 0; i < N_FFT; i++) {
		radar_cf rv = w * c->ltf_time[i];

		ref_re[i] = crealf(rv);
		ref_im[i] = cimagf(rv);
		w *= dw;
	}

	float mag2[2 * N_FFT];
#if defined(__ARM_NEON)
	{
		const float *xf = (const float *)(const void *)(xp + w0);
		float xre[2 * N_FFT + N_FFT], xim[2 * N_FFT + N_FFT];

		for (int i = 0; i < span + N_FFT; i += 4) {
			float32x4x2_t xv = vld2q_f32(xf + 2 * i);

			vst1q_f32(xre + i, xv.val[0]);
			vst1q_f32(xim + i, xv.val[1]);
		}
		for (int n = 0; n < span; n += 2) {
			float32x4_t ar0 = vdupq_n_f32(0.0f), ai0 = vdupq_n_f32(0.0f);
			float32x4_t ar1 = vdupq_n_f32(0.0f), ai1 = vdupq_n_f32(0.0f);

			for (int i = 0; i < N_FFT; i += 4) {
				float32x4_t rr = vld1q_f32(ref_re + i);
				float32x4_t ri = vld1q_f32(ref_im + i);
				float32x4_t xr0 = vld1q_f32(xre + n + i), xi0 = vld1q_f32(xim + n + i);
				float32x4_t xr1 = vld1q_f32(xre + n + 1 + i), xi1 = vld1q_f32(xim + n + 1 + i);

				ar0 = vfmsq_f32(vfmaq_f32(ar0, xr0, rr), xi0, ri);
				ai0 = vfmaq_f32(vfmaq_f32(ai0, xr0, ri), xi0, rr);
				ar1 = vfmsq_f32(vfmaq_f32(ar1, xr1, rr), xi1, ri);
				ai1 = vfmaq_f32(vfmaq_f32(ai1, xr1, ri), xi1, rr);
			}
			float sr0 = vaddvq_f32(ar0), si0 = vaddvq_f32(ai0);
			float sr1 = vaddvq_f32(ar1), si1 = vaddvq_f32(ai1);

			mag2[n] = sr0 * sr0 + si0 * si0;
			mag2[n + 1] = sr1 * sr1 + si1 * si1;
		}
	}
#else
	for (int n = 0; n < span; n++) {
		float sr = 0.0f, si = 0.0f;
		const radar_cf *xn = xp + w0 + n;

		for (int i = 0; i < N_FFT; i++) {
			float xr = crealf(xn[i]), xi = cimagf(xn[i]);

			sr += xr * ref_re[i] - xi * ref_im[i];
			si += xr * ref_im[i] + xi * ref_re[i];
		}
		mag2[n] = sr * sr + si * si;
	}
#endif

	float best = 0.0f;
	int best_n = -1;

	for (int n = 0; n < span - N_FFT; n++) {
		float m = mag2[n] + mag2[n + N_FFT];

		if (m > best) {
			best = m;
			best_n = n;
		}
	}
	if (best_n < 0)
		return plateau + STF_LEN / 2;

	int t1 = w0 + best_n;

	if (t1 < BACKOFF || t1 + 2 * N_FFT + SYM_LEN >= c->len)
		return plateau + STF_LEN / 2;

	/* 2. Fine CFO, ADC clip guard & L-LTF validity check on primary path. */
	radar_cf sum = 0;
	float pwr0 = 0.0f, pwr1 = 0.0f, ltf_peak = 0.0f;

	for (int i = 0; i < N_FFT; i++) {
		radar_cf a = xp[t1 + i], b = xp[t1 + N_FFT + i];

		sum += a * conjf(b);
		radar_cf a0 = c->x0[t1 + i], b0 = c->x0[t1 + N_FFT + i];

		pwr0 += crealf(a0 * conjf(a0)) + crealf(b0 * conjf(b0));
		float m0 = fmaxf(fmaxf(fabsf(crealf(a0)), fabsf(cimagf(a0))),
				 fmaxf(fabsf(crealf(b0)), fabsf(cimagf(b0))));

		if (m0 > ltf_peak)
			ltf_peak = m0;
		if (c->dual_rx) {
			radar_cf a1 = c->x1[t1 + i], b1 = c->x1[t1 + N_FFT + i];

			pwr1 += crealf(a1 * conjf(a1)) + crealf(b1 * conjf(b1));
			float m1 = fmaxf(fmaxf(fabsf(crealf(a1)), fabsf(cimagf(a1))),
					 fmaxf(fabsf(crealf(b1)), fabsf(cimagf(b1))));

			if (m1 > ltf_peak)
				ltf_peak = m1;
		}
	}
	/* Drop ADC-saturated L-LTF frames (14-bit full scale = 8191): clipping corrupts H1/H0 phase. */
	if (ltf_peak >= 7800.0f)
		return plateau + STF_LEN / 2;
	pwr0 /= (float)(2 * N_FFT);
	pwr1 /= (float)(2 * N_FFT);
	float pwr_p = (c->dual_rx && use_path1) ? pwr1 : pwr0;

	if (pwr_p <= 1e-6f || best < 0.20f * 2.0f * (float)N_FFT * c->ltf_energy * pwr_p)
		return plateau + STF_LEN / 2;

	double turn = fmod(coarse * (double)N_FFT / RADAR_OFDM_FS_HZ, 1.0);
	double fine = -(double)cargf(sum) / TWO_PI - turn;

	fine -= floor(fine + 0.5);
	double cfo_hz = coarse + fine * RADAR_OFDM_FS_HZ / (double)N_FFT;

	/* 3. Extract 52-subcarrier complex CSI synchronously on RX0 and RX1. */
	radar_cf y0a[N_FFT], y0b[N_FFT], y1a[N_FFT], y1b[N_FFT];
	radar_cf h0_full[N_FFT], h1_full[N_FFT];
	float h0_2[N_FFT], h1_2[N_FFT];

	memset(h0_full, 0, sizeof(h0_full));
	memset(h1_full, 0, sizeof(h1_full));
	memset(h0_2, 0, sizeof(h0_2));
	memset(h1_2, 0, sizeof(h1_2));

	symbol_fft_one(c, c->x0, t1 - BACKOFF, cfo_hz, -BACKOFF, y0a);
	symbol_fft_one(c, c->x0, t1 + N_FFT - BACKOFF, cfo_hz, N_FFT - BACKOFF, y0b);
	if (c->dual_rx) {
		symbol_fft_one(c, c->x1, t1 - BACKOFF, cfo_hz, -BACKOFF, y1a);
		symbol_fft_one(c, c->x1, t1 + N_FFT - BACKOFF, cfo_hz, N_FFT - BACKOFF, y1b);
	}

	struct radar_csi_obs obs;

	memset(&obs, 0, sizeof(obs));
	float gain0 = 0.0f, noise0 = 0.0f, gain1 = 0.0f, noise1 = 0.0f;
	int sc_i = 0;

	for (int k = -26; k <= 26; k++) {
		if (k == 0)
			continue;
		int b = bin_of(k);
		float sgn = (float)c->ltf_bin[b];

		h0_full[b] = (y0a[b] + y0b[b]) * (0.5f * sgn);
		h0_2[b] = crealf(h0_full[b] * conjf(h0_full[b]));
		gain0 += h0_2[b];
		noise0 += crealf((y0a[b] - y0b[b]) * conjf(y0a[b] - y0b[b]));
		obs.h0[sc_i] = h0_full[b];

		if (c->dual_rx) {
			h1_full[b] = (y1a[b] + y1b[b]) * (0.5f * sgn);
			h1_2[b] = crealf(h1_full[b] * conjf(h1_full[b]));
			gain1 += h1_2[b];
			noise1 += crealf((y1a[b] - y1b[b]) * conjf(y1a[b] - y1b[b]));
			obs.h1[sc_i] = h1_full[b];
		}
		sc_i++;
	}
	gain0 /= 52.0f;
	noise0 = noise0 / (2.0f * 52.0f) + 1e-9f * gain0;
	float snr0 = 10.0f * log10f(fmaxf(gain0 - 0.5f * noise0, 0.05f * noise0) / noise0);
	float snr1 = -100.0f;

	if (c->dual_rx) {
		gain1 /= 52.0f;
		noise1 = noise1 / (2.0f * 52.0f) + 1e-9f * gain1;
		snr1 = 10.0f * log10f(fmaxf(gain1 - 0.5f * noise1, 0.05f * noise1) / noise1);
	}

	int use1_dec = (c->dual_rx && snr1 > snr0);
	const radar_cf *xdec = use1_dec ? c->x1 : c->x0;
	const radar_cf *hdec = use1_dec ? h1_full : h0_full;
	const float *h2dec = use1_dec ? h1_2 : h0_2;
	float inv_n0 = 1.0f / (use1_dec ? noise1 : noise0);

	/* 4. Decode L-SIG (verifies real 802.11 OFDM frame and extracts rate/length). */
	int sig_at = t1 + 2 * N_FFT;
	radar_cf ysig[N_FFT];
	int8_t soft_sig[48];
	uint8_t sig_bits[48];

	symbol_fft_one(c, xdec, sig_at + 16 - BACKOFF, cfo_hz, (int64_t)(sig_at + 16 - BACKOFF - t1), ysig);
	demap_symbol(c, ysig, hdec, h2dec, inv_n0, 0, 1, 0, soft_sig);
	viterbi_decode(c->vit, soft_sig, 24, sig_bits, 0);

	int rate_code = (int)bitfield_u(sig_bits, 0, 4);
	const struct ofdm_rate *r = &lsig_rates[rate_code];
	int parity = 0;

	for (int i = 0; i < 18; i++)
		parity ^= sig_bits[i];
	uint16_t l_len = (uint16_t)bitfield_u(sig_bits, 5, 12);
	int tail_ok = (bitfield_u(sig_bits, 18, 6) == 0);

	if (!r->n_bpsc || sig_bits[4] || parity || !tail_ok || l_len < 10)
		return plateau + STF_LEN / 2;

	atomic_fetch_add_explicit(&c->ltf_ok, 1, memory_order_relaxed);

	obs.t_s = c->base_t_s + (double)t1 / RADAR_OFDM_FS_HZ;
	obs.l_length = l_len;
	obs.snr_db = use1_dec ? snr1 : snr0;
	obs.rssi0_dbfs = pwr_to_dbfs((double)pwr0);
	obs.rssi1_dbfs = c->dual_rx ? pwr_to_dbfs((double)pwr1) : -120.0f;
	obs.cfo_hz = (float)cfo_hz;
	obs.dual_rx = c->dual_rx;

	/* 5. Check for HT/VHT/HE or decode first 24 bytes of legacy MAC header for exact TA MAC. */
	int data_at = sig_at + SYM_LEN;
	int n_dbps = 48 * r->n_bpsc * r->num / r->den;
	int n_lsym = (16 + 8 * (int)l_len + 6 + n_dbps - 1) / n_dbps;
	int is_modern = 0;

	if (r->r500 == 12 && n_lsym >= 2 && data_at + 2 * SYM_LEN < c->len) {
		radar_cf y1[N_FFT], y2[N_FFT];
		int8_t rep[48], dummy[48];
		uint8_t reenc[48];

		symbol_fft_one(c, xdec, data_at + 16 - BACKOFF, cfo_hz,
			       (int64_t)(data_at + 16 - BACKOFF - t1), y1);
		float q1 = demap_symbol(c, y1, hdec, h2dec, inv_n0, 1, 1, 0, rep);

		viterbi_encode(sig_bits, 24, reenc);
		int same = 0;

		for (int i = 0; i < 48; i++)
			same += (rep[i] != 0 && (rep[i] > 0) == reenc[i]);

		symbol_fft_one(c, xdec, data_at + SYM_LEN + 16 - BACKOFF, cfo_hz,
			       (int64_t)(data_at + SYM_LEN + 16 - BACKOFF - t1), y2);
		float q2 = demap_symbol(c, y2, hdec, h2dec, inv_n0, 2, 1, 1, dummy);

		if (q1 > 0.30f || same >= 41 || q2 > 0.30f)
			is_modern = 1;
	}
	obs.is_ht_vht_he = (uint8_t)is_modern;

	if (!is_modern && l_len >= 16) {
		/* Decode first 16 bytes (Frame Control + Addr1 + Addr2/TA) + Viterbi flush margin (36 bits). */
		int want_bytes = 16;
		int need_bits = 16 + 8 * want_bytes + 36;
		int need_syms = (need_bits + n_dbps - 1) / n_dbps;

		if (need_syms <= n_lsym && need_syms <= 9 && data_at + need_syms * SYM_LEN < c->len) {
			int n_cbps = 48 * r->n_bpsc;
			int8_t *coded = c->dec_coded;
			int8_t *dep = c->dec_dep;
			uint8_t *dbits = c->dec_dbits;
			uint8_t hdr[16];
			int n_dec = need_syms * n_dbps;

			for (int si = 0; si < need_syms; si++) {
				radar_cf yd[N_FFT];
				int sym_pos = data_at + si * SYM_LEN + 16 - BACKOFF;

				symbol_fft_one(c, xdec, sym_pos, cfo_hz, (int64_t)(sym_pos - t1), yd);
				demap_symbol(c, yd, hdec, h2dec, inv_n0, 1 + si, r->n_bpsc, 0,
					     coded + si * n_cbps);
			}
			depuncture_bits(coded, n_dec, r->num, r->den, dep);
			viterbi_decode(c->vit, dep, n_dec, dbits, need_syms == n_lsym ? 0 : -1);
			if (descramble_hdr(dbits, want_bytes, hdr)) {
				uint8_t ver = hdr[0] & 0x03u;
				uint8_t ftype = (hdr[0] >> 2) & 0x03u;
				uint8_t fsub = (hdr[0] >> 4) & 0x0fu;

				if (ver == 0 && ftype <= 2) {
					obs.fc_type = ftype;
					obs.fc_subtype = fsub;
					/* Mgmt (0), Data (2), and Control frames with addr2 (RTS/BA/BAR/PS-Poll/CF-End). */
					int has_ta = (ftype == 0 || ftype == 2) ||
						     (ftype == 1 && (fsub == 8 || fsub == 9 || fsub == 10 ||
								     fsub == 11 || fsub == 14 || fsub == 15));
					if (has_ta && want_bytes >= 16 && mac_is_plausible_ta(hdr + 10)) {
						memcpy(obs.ta, hdr + 10, 6);
						obs.have_ta = 1;
						atomic_fetch_add_explicit(&c->mac_decoded, 1, memory_order_relaxed);
					}
				}
			}
		}
	}

	atomic_fetch_add_explicit(&c->csi_obs, 1, memory_order_relaxed);
	if (c->cb)
		c->cb(c->cb_ctx, &obs);

	/* Advance cursor past the packet's preamble (or full short packet) so we don't re-trigger
	 * on the same frame's payload while still catching closely spaced ACKs (~16 us SIFS). */
	int64_t pkt_end = c->base_sample + (int64_t)data_at + (int64_t)n_lsym * SYM_LEN;
	int64_t max_skip = c->base_sample + (int64_t)data_at + (int64_t)(40000);	/* cap 2 ms */

	if (pkt_end > max_skip)
		pkt_end = max_skip;
	return pkt_end > (c->base_sample + t1 + 2 * N_FFT) ? pkt_end : (c->base_sample + t1 + 2 * N_FFT);
}

/* ---- Streaming 20 Msps Detector Loop ---------------------------------------------------------- */

static void scan_available(struct radar_csi *c)
{
	/* Sliding window length for Schmidl-Cox L-STF detection: 48 samples (3 x 16-sample STF). */
	const int W = 48;
	const int LAG = 16;

	while (1) {
		if (c->sc_pending) {
			int64_t need = c->sc_start + BUF_NEED_TAIL;

			if (c->base_sample + c->len < need)
				break;
			c->sc_pending = 0;
			int64_t next_abs = process_candidate(c, c->sc_start, c->sc_best_acorr, c->sc_use_path1);

			if (next_abs > c->next_detect)
				c->next_detect = next_abs;
			if (c->scan_at < c->next_detect)
				c->scan_at = c->next_detect;
			c->sc_run = 0;
			continue;
		}

		int64_t abs_end = c->base_sample + c->len;
		int64_t min_start = c->base_sample + W + LAG;

		if (c->scan_at < min_start)
			c->scan_at = min_start;
		if (c->scan_at < c->next_detect)
			c->scan_at = c->next_detect;
		if (c->scan_at >= abs_end)
			break;

		/* Step by 16 samples (STF plateau is 160 samples = 10 steps) with NEON 48-tap dot product. */
		int idx = (int)(c->scan_at - c->base_sample);
		int end = c->len;

		while (idx < end) {
			/* Compute 48-sample lag-16 autocorrelation at idx (step 16). */
			float p0r = 0.0f, p0i = 0.0f, r0 = 0.0f;
			float p1r = 0.0f, p1i = 0.0f, r1 = 0.0f;
			const radar_cf *a0 = c->x0 + idx - W;
			const radar_cf *b0 = a0 - LAG;
#if defined(__ARM_NEON)
			{
				const float *fa = (const float *)(const void *)a0;
				const float *fb = (const float *)(const void *)b0;
				float32x4_t vpr = vdupq_n_f32(0.0f), vpi = vdupq_n_f32(0.0f), vr = vdupq_n_f32(0.0f);

				for (int k = 0; k < W; k += 4) {
					float32x4x2_t va = vld2q_f32(fa + 2 * k);
					float32x4x2_t vb = vld2q_f32(fb + 2 * k);

					vpr = vmlaq_f32(vmlaq_f32(vpr, va.val[0], vb.val[0]), va.val[1], vb.val[1]);
					vpi = vmlsq_f32(vmlaq_f32(vpi, va.val[1], vb.val[0]), va.val[0], vb.val[1]);
					vr = vmlaq_f32(vmlaq_f32(vr, va.val[0], va.val[0]), va.val[1], va.val[1]);
				}
				p0r = vaddvq_f32(vpr);
				p0i = vaddvq_f32(vpi);
				r0 = vaddvq_f32(vr);
			}
#else
			for (int k = 0; k < W; k++) {
				float ar = crealf(a0[k]), ai = cimagf(a0[k]);
				float br = crealf(b0[k]), bi = cimagf(b0[k]);

				p0r += ar * br + ai * bi;
				p0i += ai * br - ar * bi;
				r0 += ar * ar + ai * ai;
			}
#endif
			float m0 = (r0 > 1e-6f) ? ((p0r * p0r + p0i * p0i) / (r0 * r0)) : 0.0f;
			float m_best = m0;
			float r_best = r0;
			radar_cf ac_best = p0r + I * p0i;
			int use1 = 0;

			/* Only evaluate Path 1 Schmidl-Cox when Path 0 didn't already clearly trigger. */
			if (c->dual_rx && !(m0 >= 0.50f && r0 > 3.0f * (float)W * c->noise_pwr)) {
				const radar_cf *a1 = c->x1 + idx - W;
				const radar_cf *b1 = a1 - LAG;
#if defined(__ARM_NEON)
				{
					const float *fa = (const float *)(const void *)a1;
					const float *fb = (const float *)(const void *)b1;
					float32x4_t vpr = vdupq_n_f32(0.0f), vpi = vdupq_n_f32(0.0f), vr = vdupq_n_f32(0.0f);

					for (int k = 0; k < W; k += 4) {
						float32x4x2_t va = vld2q_f32(fa + 2 * k);
						float32x4x2_t vb = vld2q_f32(fb + 2 * k);

						vpr = vmlaq_f32(vmlaq_f32(vpr, va.val[0], vb.val[0]), va.val[1], vb.val[1]);
						vpi = vmlsq_f32(vmlaq_f32(vpi, va.val[1], vb.val[0]), va.val[0], vb.val[1]);
						vr = vmlaq_f32(vmlaq_f32(vr, va.val[0], va.val[0]), va.val[1], va.val[1]);
					}
					p1r = vaddvq_f32(vpr);
					p1i = vaddvq_f32(vpi);
					r1 = vaddvq_f32(vr);
				}
#else
				for (int k = 0; k < W; k++) {
					float ar = crealf(a1[k]), ai = cimagf(a1[k]);
					float br = crealf(b1[k]), bi = cimagf(b1[k]);

					p1r += ar * br + ai * bi;
					p1i += ai * br - ar * bi;
					r1 += ar * ar + ai * ai;
				}
#endif
				float m1 = (r1 > 1e-6f) ? ((p1r * p1r + p1i * p1i) / (r1 * r1)) : 0.0f;

				if (m1 > m0 && r1 > 0.25f * r0) {
					m_best = m1;
					r_best = r1;
					ac_best = p1r + I * p1i;
					use1 = 1;
				}
			}

			float avg_p = r_best / (float)W;

			if (c->noise_pwr <= 0.0f)
				c->noise_pwr = avg_p > 1e-6f ? avg_p : 1.0f;

			if (m_best >= 0.58f && avg_p > 3.0f * c->noise_pwr) {
				if (c->sc_run == 0) {
					c->sc_start = c->base_sample + idx - W;
					c->sc_best_metric = m_best;
					c->sc_best_acorr = ac_best;
					c->sc_use_path1 = use1;
				} else if (m_best > c->sc_best_metric) {
					c->sc_best_metric = m_best;
					c->sc_best_acorr = ac_best;
					c->sc_use_path1 = use1;
				}
				c->sc_run += 16;
				if (c->sc_run >= 48) {
					/* Confirmed STF plateau! Queue L-LTF extraction once tail arrives. */
					atomic_fetch_add_explicit(&c->triggers, 1, memory_order_relaxed);
					c->sc_pending = 1;
					c->scan_at = c->base_sample + idx + 16;
					break;
				}
			} else {
				/* Quiet / non-STF: update noise floor EMA slowly. */
				if (avg_p < 4.0f * c->noise_pwr)
					c->noise_pwr += (avg_p - c->noise_pwr) * 0.02f;
				else
					c->noise_pwr += (avg_p - c->noise_pwr) * 0.001f;
				c->sc_run = 0;
			}
			idx += 16;
		}
		if (!c->sc_pending) {
			c->scan_at = c->base_sample + idx;
			break;
		}
	}

	/* Compact buffer when > 2048 samples consumed, preserving enough lookback for pending/lag. */
	int64_t keep_from = c->sc_pending ? (c->sc_start - 64) : (c->scan_at - 128);

	if (keep_from < c->base_sample)
		keep_from = c->base_sample;
	int drop = (int)(keep_from - c->base_sample);

	if (drop > 1024 && drop < c->len) {
		int rem = c->len - drop;

		memmove(c->x0, c->x0 + drop, (size_t)rem * sizeof(c->x0[0]));
		if (c->dual_rx)
			memmove(c->x1, c->x1 + drop, (size_t)rem * sizeof(c->x1[0]));
		c->len = rem;
		c->base_sample += drop;
		c->base_t_s += (double)drop / RADAR_OFDM_FS_HZ;
	} else if (drop >= c->len && c->len > 256) {
		int keep = 256;
		int d2 = c->len - keep;

		memmove(c->x0, c->x0 + d2, (size_t)keep * sizeof(c->x0[0]));
		if (c->dual_rx)
			memmove(c->x1, c->x1 + d2, (size_t)keep * sizeof(c->x1[0]));
		c->len = keep;
		c->base_sample += d2;
		c->base_t_s += (double)d2 / RADAR_OFDM_FS_HZ;
	}
}

/* ---- 40 Msps -> 20 Msps Fast 15-Tap /2 Half-Band Decimator ------------------------------------ */

static int hb_decim_finish(struct hb_decim *hb, int m, radar_cf *out)
{
	/* Output y[k] = 0.5 * od[k - HB_SIDE] + sum_{j=0..HB_SIDE-1} h[j] * (ev[k-HB_SIDE+j+1] + ev[k-HB_SIDE-j]) */
	int k = 0;
#if defined(__ARM_NEON)
	const float32x4_t v_half = vdupq_n_f32(0.5f);
	const float32x4_t h0 = vdupq_n_f32(ddc_hb_wide[0]);
	const float32x4_t h1 = vdupq_n_f32(ddc_hb_wide[1]);
	const float32x4_t h2 = vdupq_n_f32(ddc_hb_wide[2]);
	const float32x4_t h3 = vdupq_n_f32(ddc_hb_wide[3]);
	float *out_f = (float *)(void *)out;

	for (; k + 4 <= m; k += 4) {
		int c = HB_HIST + k - HB_SIDE;
		float32x4_t sr = vmulq_f32(v_half, vld1q_f32(hb->od_re + c));
		float32x4_t si = vmulq_f32(v_half, vld1q_f32(hb->od_im + c));

		sr = vmlaq_f32(sr, h0, vaddq_f32(vld1q_f32(hb->ev_re + c + 1), vld1q_f32(hb->ev_re + c)));
		si = vmlaq_f32(si, h0, vaddq_f32(vld1q_f32(hb->ev_im + c + 1), vld1q_f32(hb->ev_im + c)));
		sr = vmlaq_f32(sr, h1, vaddq_f32(vld1q_f32(hb->ev_re + c + 2), vld1q_f32(hb->ev_re + c - 1)));
		si = vmlaq_f32(si, h1, vaddq_f32(vld1q_f32(hb->ev_im + c + 2), vld1q_f32(hb->ev_im + c - 1)));
		sr = vmlaq_f32(sr, h2, vaddq_f32(vld1q_f32(hb->ev_re + c + 3), vld1q_f32(hb->ev_re + c - 2)));
		si = vmlaq_f32(si, h2, vaddq_f32(vld1q_f32(hb->ev_im + c + 3), vld1q_f32(hb->ev_im + c - 2)));
		sr = vmlaq_f32(sr, h3, vaddq_f32(vld1q_f32(hb->ev_re + c + 4), vld1q_f32(hb->ev_re + c - 3)));
		si = vmlaq_f32(si, h3, vaddq_f32(vld1q_f32(hb->ev_im + c + 4), vld1q_f32(hb->ev_im + c - 3)));
		float32x4x2_t res = { .val = { sr, si } };

		vst2q_f32(out_f + 2 * k, res);
	}
#endif
	for (; k < m; k++) {
		int c = HB_HIST + k - HB_SIDE;
		float sr = 0.5f * hb->od_re[c];
		float si = 0.5f * hb->od_im[c];

		for (int j = 0; j < HB_SIDE; j++) {
			float h = ddc_hb_wide[j];

			sr += h * (hb->ev_re[c + 1 + j] + hb->ev_re[c - j]);
			si += h * (hb->ev_im[c + 1 + j] + hb->ev_im[c - j]);
		}
		out[k] = sr + I * si;
	}
	memmove(hb->ev_re, hb->ev_re + m, HB_HIST * sizeof(float));
	memmove(hb->ev_im, hb->ev_im + m, HB_HIST * sizeof(float));
	memmove(hb->od_re, hb->od_re + m, HB_HIST * sizeof(float));
	memmove(hb->od_im, hb->od_im + m, HB_HIST * sizeof(float));
	return m;
}

/* ---- Public API ------------------------------------------------------------------------------- */

struct radar_csi *radar_csi_new(int dual_rx, double fs_in_hz, radar_csi_fn cb, void *ctx)
{
	static const int bpsc[4] = { 1, 2, 4, 6 };
	struct radar_csi *c = calloc(1, sizeof(*c));

	if (!c)
		return NULL;
	c->dual_rx = dual_rx ? 1 : 0;
	c->fs_in_hz = fs_in_hz > 0.0 ? fs_in_hz : RADAR_RAW_FS_HZ;
	c->cb = cb;
	c->cb_ctx = ctx;
	c->fft64 = kiss_fft_alloc(N_FFT, 0, NULL, NULL);
	c->vit = viterbi_new(12 * 48 * 6 + 64);
	for (int i = 0; i < 4; i++)
		c->deint[bpsc[i]] = make_deint(bpsc[i]);
	if (!c->fft64 || !c->vit || !c->deint[1] || !c->deint[2] || !c->deint[4] || !c->deint[6]) {
		radar_csi_free(c);
		return NULL;
	}

	int dn = 0;
	float freq[N_FFT] = { 0 };

	for (int k = -26; k <= 26; k++) {
		int b = bin_of(k);
		int v = ltf_seq[k + 26];
		int is_pilot = (k == -21 || k == -7 || k == 7 || k == 21);

		c->ltf_bin[b] = (int8_t)v;
		freq[b] = (float)v;
		if (k != 0 && !is_pilot)
			c->data_bin[dn++] = (uint8_t)b;
	}
	for (int i = 0; i < N_FFT; i++) {
		double sr = 0.0, si = 0.0;

		for (int k = 0; k < N_FFT; k++) {
			if (freq[k] == 0.0f)
				continue;
			double a = TWO_PI * (double)(k * i) / (double)N_FFT;

			sr += (double)freq[k] * cos(a);
			si += (double)freq[k] * sin(a);
		}
		c->ltf_time[i] = (float)sr - I * (float)si;
		c->ltf_energy += (float)(sr * sr + si * si);
	}
	unsigned int x = 0x7fu;

	for (int i = 0; i < 127; i++) {
		unsigned int fb = ((x >> 3) ^ (x >> 6)) & 1u;

		c->polarity[i] = fb ? -1 : 1;
		x = ((x << 1) | fb) & 0x7fu;
	}
	return c;
}

void radar_csi_free(struct radar_csi *c)
{
	if (!c)
		return;
	free(c->fft64);
	viterbi_free(c->vit);
	for (int i = 0; i < 7; i++)
		free(c->deint[i]);
	free(c);
}

void radar_csi_reset(struct radar_csi *c)
{
	if (!c)
		return;
	memset(&c->hb0, 0, sizeof(c->hb0));
	memset(&c->hb1, 0, sizeof(c->hb1));
	c->len = 0;
	c->base_sample = 0;
	c->base_t_s = 0.0;
	c->scan_at = 0;
	c->next_detect = 0;
	c->sc_run = 0;
	c->sc_pending = 0;
	c->noise_pwr = 0.0f;
	c->slice_noise_p0 = 0.0f;
	c->slice_noise_p1 = 0.0f;
	c->slice_hang = 0;
	c->dc_primed = 0;
}

/* Ultra-fast strided slice energy probe (< 1.5 us/slice): checks 64 beats (128 sample pairs)
 * across the 8 KiB slice so empty thermal-noise slices skip float32 unpack + HB FIR + Schmidl-Cox. */
int radar_csi_slice_active(struct radar_csi *c, const uint32_t *words, int n_words)
{
	if (!c || !words || n_words < 64)
		return 1;
	float p0 = 0.0f, p1 = 0.0f, top = 0.0f;
	float s0i = 0.0f, s0q = 0.0f, s1i = 0.0f, s1q = 0.0f;
	const float dc0i = c->dc_primed ? c->dc0_i : 0.0f;
	const float dc0q = c->dc_primed ? c->dc0_q : 0.0f;
	const float dc1i = c->dc_primed ? c->dc1_i : 0.0f;
	const float dc1q = c->dc_primed ? c->dc1_q : 0.0f;
	int cnt = 0;

	if (c->dual_rx) {
		int n_beats = n_words / 4;

		for (int b = 0; b < n_beats; b += 16) {
			const uint32_t *bt = words + 4 * b;
			float v0i = (float)((int32_t)(bt[0] << 2) >> 18);
			float v0q = (float)((int32_t)(bt[0] << 18) >> 18);
			float v1i = (float)((int32_t)(bt[2] << 2) >> 18);
			float v1q = (float)((int32_t)(bt[2] << 18) >> 18);

			s0i += v0i; s0q += v0q; s1i += v1i; s1q += v1q;
			float d0i = v0i - dc0i, d0q = v0q - dc0q;
			float d1i = v1i - dc1i, d1q = v1q - dc1q;

			p0 += d0i * d0i + d0q * d0q;
			p1 += d1i * d1i + d1q * d1q;
			float a = fmaxf(fmaxf(fabsf(v0i), fabsf(v0q)), fmaxf(fabsf(v1i), fabsf(v1q)));

			if (a > top)
				top = a;
			cnt++;
		}
	} else {
		for (int k = 0; k < n_words; k += 16) {
			uint32_t w0 = words[k];
			float v0i = (float)((int32_t)(w0 << 2) >> 18);
			float v0q = (float)((int32_t)(w0 << 18) >> 18);

			s0i += v0i; s0q += v0q;
			float d0i = v0i - dc0i, d0q = v0q - dc0q;

			p0 += d0i * d0i + d0q * d0q;
			float a = fmaxf(fabsf(v0i), fabsf(v0q));

			if (a > top)
				top = a;
			cnt++;
		}
	}
	if (cnt <= 0)
		return 1;
	p0 /= (float)cnt;
	p1 /= (float)cnt;

	if (!c->dc_primed) {
		c->dc0_i = s0i / (float)cnt;
		c->dc0_q = s0q / (float)cnt;
		if (c->dual_rx) {
			c->dc1_i = s1i / (float)cnt;
			c->dc1_q = s1q / (float)cnt;
		}
		c->dc_primed = 1;
		return 1;
	}
	int itop = (int)top;
	int prev_p = atomic_load_explicit(&c->peak_adc, memory_order_relaxed);

	if (itop > prev_p)
		atomic_store_explicit(&c->peak_adc, itop, memory_order_relaxed);
	if (top >= 7600.0f)
		atomic_fetch_add_explicit(&c->clip_looks, 1, memory_order_relaxed);

	if (c->slice_noise_p0 <= 0.0f) {
		c->slice_noise_p0 = p0 > 1.0f ? p0 : 1.0f;
		c->slice_noise_p1 = p1 > 1.0f ? p1 : 1.0f;
		return 1;
	}
	/* Compare each path against its OWN noise floor so per-chain LNA differences never jam gate open. */
	int hot = (p0 >= 2.5f * c->slice_noise_p0) || (c->dual_rx && p1 >= 2.5f * c->slice_noise_p1);

	if (hot) {
		/* Slowly adapt floor upward even while hot so a band/channel floor jump (e.g. congested
		 * 2.4 GHz) can never latch the energy gate permanently open and overflow the RX ring. */
		if (p0 > c->slice_noise_p0)
			c->slice_noise_p0 += (p0 - c->slice_noise_p0) * 0.0005f;
		if (c->dual_rx && p1 > c->slice_noise_p1)
			c->slice_noise_p1 += (p1 - c->slice_noise_p1) * 0.0005f;
		c->slice_hang = 3;
		return 1;
	}
	/* Quiet slice: track each path's floor fast downward, gently upward, and keep DC fresh. */
	c->slice_noise_p0 += (p0 - c->slice_noise_p0) * (p0 < c->slice_noise_p0 ? 0.05f : 0.004f);
	if (c->slice_noise_p0 < 1.0f)
		c->slice_noise_p0 = 1.0f;
	if (c->dual_rx) {
		c->slice_noise_p1 += (p1 - c->slice_noise_p1) * (p1 < c->slice_noise_p1 ? 0.05f : 0.004f);
		if (c->slice_noise_p1 < 1.0f)
			c->slice_noise_p1 = 1.0f;
	}
	c->dc0_i += (s0i / (float)cnt - c->dc0_i) * (1.0f / 256.0f);
	c->dc0_q += (s0q / (float)cnt - c->dc0_q) * (1.0f / 256.0f);
	if (c->dual_rx) {
		c->dc1_i += (s1i / (float)cnt - c->dc1_i) * (1.0f / 256.0f);
		c->dc1_q += (s1q / (float)cnt - c->dc1_q) * (1.0f / 256.0f);
	}
	if (c->sc_pending || c->sc_run > 0)
		return 1;
	if (c->slice_hang > 0) {
		c->slice_hang--;
		return 1;
	}
	return 0;
}

void radar_csi_feed_cf20(struct radar_csi *c, const radar_cf *x0, const radar_cf *x1, int n, double start_t_s)
{
	if (!c || !x0 || n <= 0)
		return;
	int off = 0;

	if (c->len == 0 && c->base_sample == 0)
		c->base_t_s = start_t_s;
	while (off < n) {
		int room = BUF_CAP - c->len;

		if (room <= 0) {
			/* Safety drop if a huge stall ever filled BUF_CAP. */
			int drop = BUF_CAP / 2;

			memmove(c->x0, c->x0 + drop, (size_t)(c->len - drop) * sizeof(c->x0[0]));
			if (c->dual_rx)
				memmove(c->x1, c->x1 + drop, (size_t)(c->len - drop) * sizeof(c->x1[0]));
			c->len -= drop;
			c->base_sample += drop;
			c->base_t_s += (double)drop / RADAR_OFDM_FS_HZ;
			c->sc_pending = 0;
			c->sc_run = 0;
			room = BUF_CAP - c->len;
		}
		int take = n - off;

		if (take > room)
			take = room;
		memcpy(c->x0 + c->len, x0 + off, (size_t)take * sizeof(c->x0[0]));
		if (c->dual_rx && x1)
			memcpy(c->x1 + c->len, x1 + off, (size_t)take * sizeof(c->x1[0]));
		c->len += take;
		off += take;
		scan_available(c);
	}
}

void radar_csi_feed_raw14(struct radar_csi *c, const uint32_t *words, int n_words, double slice_t_s)
{
	if (!c || !words || n_words <= 0)
		return;
	float *ev0r = c->hb0.ev_re + HB_HIST, *ev0i = c->hb0.ev_im + HB_HIST;
	float *od0r = c->hb0.od_re + HB_HIST, *od0i = c->hb0.od_im + HB_HIST;
	float *ev1r = c->hb1.ev_re + HB_HIST, *ev1i = c->hb1.ev_im + HB_HIST;
	float *od1r = c->hb1.od_re + HB_HIST, *od1i = c->hb1.od_im + HB_HIST;
	float s0i = 0.0f, s0q = 0.0f, s1i = 0.0f, s1q = 0.0f, top = 0.0f;
	const float dc0i = c->dc_primed ? c->dc0_i : 0.0f;
	const float dc0q = c->dc_primed ? c->dc0_q : 0.0f;
	const float dc1i = c->dc_primed ? c->dc1_i : 0.0f;
	const float dc1q = c->dc_primed ? c->dc1_q : 0.0f;
	int n_samp = 0, m = 0;

	if (c->dual_rx) {
		/* 4-word beats: w0,w1 = path 0 (t,t+1); w2,w3 = path 1 (t,t+1).
		 * Fused NEON unpack + DC subtract + even/odd split directly into halfband buffers! */
		int n_beats = n_words / 4;

		if (n_beats > 1024)
			n_beats = 1024;
		n_samp = 2 * n_beats;
		m = n_beats;
		int b = 0;
#if defined(__ARM_NEON)
		const float32x4_t v_dc0i = vdupq_n_f32(dc0i), v_dc0q = vdupq_n_f32(dc0q);
		const float32x4_t v_dc1i = vdupq_n_f32(dc1i), v_dc1q = vdupq_n_f32(dc1q);
		int32x4_t v_s0i = vdupq_n_s32(0), v_s0q = vdupq_n_s32(0);
		int32x4_t v_s1i = vdupq_n_s32(0), v_s1q = vdupq_n_s32(0);
		int16x8_t v_top = vdupq_n_s16(0);

		for (; b + 4 <= n_beats; b += 4) {
			const uint64_t *bp = (const uint64_t *)(const void *)(words + 4 * b);
			uint64x2x2_t b0 = vld2q_u64(bp);
			uint64x2x2_t b1 = vld2q_u64(bp + 4);
			int16x8x2_t raw0 = vuzpq_s16(vreinterpretq_s16_u64(b0.val[0]),
						     vreinterpretq_s16_u64(b1.val[0]));
			int16x8x2_t raw1 = vuzpq_s16(vreinterpretq_s16_u64(b0.val[1]),
						     vreinterpretq_s16_u64(b1.val[1]));
			int16x8_t q0 = vshrq_n_s16(vshlq_n_s16(raw0.val[0], 2), 2);
			int16x8_t i0 = vshrq_n_s16(vshlq_n_s16(raw0.val[1], 2), 2);
			int16x8_t q1 = vshrq_n_s16(vshlq_n_s16(raw1.val[0], 2), 2);
			int16x8_t i1 = vshrq_n_s16(vshlq_n_s16(raw1.val[1], 2), 2);

			v_top = vmaxq_s16(v_top, vmaxq_s16(vabsq_s16(i0), vabsq_s16(q0)));
			v_top = vmaxq_s16(v_top, vmaxq_s16(vabsq_s16(i1), vabsq_s16(q1)));
			v_s0i = vpadalq_s16(v_s0i, i0);
			v_s0q = vpadalq_s16(v_s0q, q0);
			v_s1i = vpadalq_s16(v_s1i, i1);
			v_s1q = vpadalq_s16(v_s1q, q1);

			float32x4_t f0i_lo = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(i0))), v_dc0i);
			float32x4_t f0i_hi = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(i0))), v_dc0i);
			float32x4_t f0q_lo = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(q0))), v_dc0q);
			float32x4_t f0q_hi = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(q0))), v_dc0q);
			float32x4_t f1i_lo = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(i1))), v_dc1i);
			float32x4_t f1i_hi = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(i1))), v_dc1i);
			float32x4_t f1q_lo = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_low_s16(q1))), v_dc1q);
			float32x4_t f1q_hi = vsubq_f32(vcvtq_f32_s32(vmovl_s16(vget_high_s16(q1))), v_dc1q);

			vst1q_f32(ev0r + b, vuzp1q_f32(f0i_lo, f0i_hi));
			vst1q_f32(od0r + b, vuzp2q_f32(f0i_lo, f0i_hi));
			vst1q_f32(ev0i + b, vuzp1q_f32(f0q_lo, f0q_hi));
			vst1q_f32(od0i + b, vuzp2q_f32(f0q_lo, f0q_hi));
			vst1q_f32(ev1r + b, vuzp1q_f32(f1i_lo, f1i_hi));
			vst1q_f32(od1r + b, vuzp2q_f32(f1i_lo, f1i_hi));
			vst1q_f32(ev1i + b, vuzp1q_f32(f1q_lo, f1q_hi));
			vst1q_f32(od1i + b, vuzp2q_f32(f1q_lo, f1q_hi));
		}
		s0i = (float)vaddvq_s32(v_s0i);
		s0q = (float)vaddvq_s32(v_s0q);
		s1i = (float)vaddvq_s32(v_s1i);
		s1q = (float)vaddvq_s32(v_s1q);
		top = (float)vmaxvq_s16(v_top);
#endif
		for (; b < n_beats; b++) {
			const uint32_t *bt = words + 4 * b;
			float v0ie = (float)((int32_t)(bt[0] << 2) >> 18);
			float v0qe = (float)((int32_t)(bt[0] << 18) >> 18);
			float v0io = (float)((int32_t)(bt[1] << 2) >> 18);
			float v0qo = (float)((int32_t)(bt[1] << 18) >> 18);
			float v1ie = (float)((int32_t)(bt[2] << 2) >> 18);
			float v1qe = (float)((int32_t)(bt[2] << 18) >> 18);
			float v1io = (float)((int32_t)(bt[3] << 2) >> 18);
			float v1qo = (float)((int32_t)(bt[3] << 18) >> 18);

			ev0r[b] = v0ie - dc0i; ev0i[b] = v0qe - dc0q;
			od0r[b] = v0io - dc0i; od0i[b] = v0qo - dc0q;
			ev1r[b] = v1ie - dc1i; ev1i[b] = v1qe - dc1q;
			od1r[b] = v1io - dc1i; od1i[b] = v1qo - dc1q;
			s0i += v0ie + v0io; s0q += v0qe + v0qo;
			s1i += v1ie + v1io; s1q += v1qe + v1qo;
			float a = fmaxf(fmaxf(fabsf(v0ie), fabsf(v0qe)), fmaxf(fabsf(v0io), fabsf(v0qo)));
			float a1 = fmaxf(fmaxf(fabsf(v1ie), fabsf(v1qe)), fmaxf(fabsf(v1io), fabsf(v1qo)));

			if (a > top) top = a;
			if (a1 > top) top = a1;
		}
	} else {
		n_samp = (n_words > 2048 ? 2048 : n_words) & ~1;
		m = n_samp / 2;
		for (int k = 0; k < m; k++) {
			uint32_t we = words[2 * k], wo = words[2 * k + 1];
			float vie = (float)((int32_t)(we << 2) >> 18);
			float vqe = (float)((int32_t)(we << 18) >> 18);
			float vio = (float)((int32_t)(wo << 2) >> 18);
			float vqo = (float)((int32_t)(wo << 18) >> 18);

			ev0r[k] = vie - dc0i; ev0i[k] = vqe - dc0q;
			od0r[k] = vio - dc0i; od0i[k] = vqo - dc0q;
			s0i += vie + vio; s0q += vqe + vqo;
			float a = fmaxf(fmaxf(fabsf(vie), fabsf(vqe)), fmaxf(fabsf(vio), fabsf(vqo)));

			if (a > top) top = a;
		}
	}
	if (m < 2)
		return;

	int itop = (int)top;
	int prev_p = atomic_load_explicit(&c->peak_adc, memory_order_relaxed);

	if (itop > prev_p)
		atomic_store_explicit(&c->peak_adc, itop, memory_order_relaxed);
	if (top >= 7600.0f)
		atomic_fetch_add_explicit(&c->clip_looks, 1, memory_order_relaxed);

	float inv_n = 1.0f / (float)n_samp;
	float alpha = c->dc_primed ? (1.0f / 256.0f) : 1.0f;

	c->dc0_i += (s0i * inv_n - c->dc0_i) * alpha;
	c->dc0_q += (s0q * inv_n - c->dc0_q) * alpha;
	if (c->dual_rx) {
		c->dc1_i += (s1i * inv_n - c->dc1_i) * alpha;
		c->dc1_q += (s1q * inv_n - c->dc1_q) * alpha;
	}
	c->dc_primed = 1;

	/* Decimate 40 Msps -> 20 Msps via 15-tap NEON half-band FIR. */
	int n20 = hb_decim_finish(&c->hb0, m, c->dec0);

	if (c->dual_rx)
		(void)hb_decim_finish(&c->hb1, m, c->dec1);

	/* Keep timestamp aligned with the incoming slice clock. */
	if (c->len == 0) {
		c->base_t_s = slice_t_s;
	} else {
		double expected_end = c->base_t_s + (double)c->len / RADAR_OFDM_FS_HZ;

		if (fabs(slice_t_s - expected_end) > 0.005)
			c->base_t_s = slice_t_s - (double)c->len / RADAR_OFDM_FS_HZ;
	}
	radar_csi_feed_cf20(c, c->dec0, c->dual_rx ? c->dec1 : NULL, n20, slice_t_s);
}

void radar_csi_take_stats(struct radar_csi *c, struct radar_stats *out)
{
	if (!c || !out)
		return;
	out->triggers = atomic_load_explicit(&c->triggers, memory_order_relaxed);
	out->ltf_ok = atomic_load_explicit(&c->ltf_ok, memory_order_relaxed);
	out->mac_decoded = atomic_load_explicit(&c->mac_decoded, memory_order_relaxed);
	out->csi_obs = atomic_load_explicit(&c->csi_obs, memory_order_relaxed);
	out->peak_adc = atomic_exchange_explicit(&c->peak_adc, 0, memory_order_relaxed);
	out->clip_looks = atomic_exchange_explicit(&c->clip_looks, 0, memory_order_relaxed);
}
