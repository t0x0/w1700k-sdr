// SPDX-License-Identifier: MIT
/* Per-transmitter Coherent CSI Ratio, Direct Irregular-Time Complex DFT (NUFFT),
 * Hampel Outlier Rejection, Condo-Hardened Motion Detector & Breathing Estimator
 * for w1700k-radard (radar.h).
 *
 * Key signal-processing choices for dense multi-AP Wi-Fi environments:
 *   1. Direct Irregular-Time Complex DFT (NUFFT) evaluated at exact packet timestamps t_m:
 *      Eliminates the sinc^2 low-pass filtering artifact of uniform-grid linear interpolation
 *      that turns white AWGN / burst gaps into fake +-0.4..2 Hz spectral mounds around DC.
 *   2. Beacon vs. Data separation per MAC TA:
 *      AP beacons use fixed omni/CDD transmit steering, whereas data/QoS/MU-MIMO frames switch
 *      TX precoding matrices per client. Keeping beacons separate prevents precoder jumps from
 *      imitating physical motion, and auto-selection prefers high-SNR/high-coherence local APs.
 *   3. Hampel median-deviation outlier downweighting + spectral-prominence gating + 2-tick
 *      confirmation hysteresis so stationary condo APs sit cleanly at STILL while real walking,
 *      waving, and breathing trigger immediately with signed Doppler velocity.
 */
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "radar.h"
#include "event_emit.h"

#define TWO_PI          6.283185307179586
#define C_LIGHT_MPS     299792458.0
#define SRC_TABLE_CAP   64		/* Internal source table (top RADAR_MAX_SOURCES exported) */
#define SRC_RING_CAP    1024		/* Per-source timestamped CSI snapshots */
#define SRC_EXPIRE_S    30.0		/* Drop idle sources after 30 s */
#define NUFFT_MAX_M     256		/* Max packets per STFT window (subsampled evenly if denser) */
#define VITALS_DIM      (2 * RADAR_SUBCARRIERS)	/* 104 real+imag CSI channels for PC1 vitals */
#define BR_BINS         60		/* 0.09 .. 0.58 Hz (5.4 .. 34.8 BPM) */
#define HR_BINS         64		/* 0.80 .. 1.96 Hz (48.0 .. 117.6 BPM) */
#define BG_BINS         20		/* 2.20 .. 3.80 Hz background noise reference */

struct csi_sample {
	double t_s;
	float snr_db;
	radar_cf z[RADAR_SUBCARRIERS];	/* Coherent RX1/RX0 ratio (or real normalized |H0|) */
	float amp[RADAR_SUBCARRIERS];	/* Normalized |H0| (or avg |H0|,|H1|) for profile plot */
	float phase_deg;
	float coherence;
	int is_ratio;
};

struct radar_source {
	int used;
	int id;
	int have_ta;
	int is_beacon;			/* 1 = fixed-steering Beacon/Mgmt, 0 = Data/Ctrl/VHT/HE */
	uint8_t ta[6];
	char label[24];
	uint64_t frames;
	double first_s;
	double last_s;
	float snr_ema;
	float rssi_ema;
	float cfo_ema;
	float phase_deg;
	float coherence;

	/* Ring buffer of recent CSI observations (oldest..newest). */
	struct csi_sample ring[SRC_RING_CAP];
	int head;			/* Next write index */
	int count;			/* Valid entries (<= SRC_RING_CAP) */

	/* Smoothed motion & spectral state. */
	float motion_score;
	float motion_raw;
	float quiet_floor;		/* Adaptive quiet-room coherent baseline */
	int floor_primed;
	int motion_hits;		/* Consecutive ticks above threshold (hysteresis) */
	int state;
	float peak_doppler_hz;
	float peak_vel_ms;
	float breath_bpm;
	float breath_conf;
	float breath_wave;		/* Sign-stabilized PC1 respiration displacement (-1..+1) */
	float breath_pc1_prev[VITALS_DIM];
	int have_breath_pc1;
	float heart_bpm;
	float heart_conf;
	float last_fps;
	double last_bus_emit_s;
	float last_amp[RADAR_SUBCARRIERS];
	float last_phase[RADAR_SUBCARRIERS];
};

struct radar_doppler {
	pthread_mutex_t lock;
	struct radar_config cfg;
	struct radar_source srcs[SRC_TABLE_CAP];
	struct radar_source work_set[RADAR_MAX_MONITORED];	/* Lock-free snapshots for NUFFT */
	struct radar_source_info all_srcs_buf[SRC_TABLE_CAP];	/* Scratch for export sorting */
	float work_dopp[RADAR_MAX_MONITORED][RADAR_DOPPLER_BINS];
	int last_mon_ids[RADAR_MAX_MONITORED];
	int last_mon_n;
	float er[NUFFT_MAX_M][RADAR_DOPPLER_BINS];
	float ei[NUFFT_MAX_M][RADAR_DOPPLER_BINS];
	float R[NUFFT_MAX_M][VITALS_DIM];
	float Rhp[NUFFT_MAX_M][VITALS_DIM];
	int next_id;
	int last_auto_id;
	float motion_hist[RADAR_HIST_LEN];
	int hist_n;
	uint64_t frame_seq;
};

static inline double clamp_d(double v, double lo, double hi)
{
	return v < lo ? lo : (v > hi ? hi : v);
}

static inline float clamp_f(float v, float lo, float hi)
{
	return v < lo ? lo : (v > hi ? hi : v);
}

static void format_mac_label(const uint8_t ta[6], int is_beacon, char out[24])
{
	if (is_beacon) {
		snprintf(out, 24, "%02X:%02X:%02X:%02X:%02X:%02X",
			 ta[0], ta[1], ta[2], ta[3], ta[4], ta[5]);
	} else {
		snprintf(out, 24, "%02X:%02X:%02X:%02X:%02X:%02X D",
			 ta[0], ta[1], ta[2], ta[3], ta[4], ta[5]);
	}
}

static float median_f(float *vals, int n)
{
	if (n <= 0)
		return 0.0f;
	for (int i = 1; i < n; i++) {
		float key = vals[i];
		int j = i - 1;

		while (j >= 0 && vals[j] > key) {
			vals[j + 1] = vals[j];
			j--;
		}
		vals[j + 1] = key;
	}
	return vals[n / 2];
}

/* Convert raw dual-RX or single-RX 52-subcarrier CSI into a phase-coherent, gain-invariant vector. */
static void build_csi_sample(const struct radar_csi_obs *obs, int csi_mode, struct csi_sample *s)
{
	memset(s, 0, sizeof(*s));
	s->t_s = obs->t_s;
	s->snr_db = obs->snr_db;

	float p0_sum = 0.0f, p1_sum = 0.0f;

	for (int k = 0; k < RADAR_SUBCARRIERS; k++) {
		p0_sum += crealf(obs->h0[k] * conjf(obs->h0[k]));
		if (obs->dual_rx)
			p1_sum += crealf(obs->h1[k] * conjf(obs->h1[k]));
	}
	float p0_mean = p0_sum / (float)RADAR_SUBCARRIERS;
	float p1_mean = p1_sum / (float)RADAR_SUBCARRIERS;
	float rms0 = sqrtf(p0_mean + 1e-12f);
	float rms1 = sqrtf(p1_mean + 1e-12f);

	int use_ratio = (csi_mode != RADAR_CSI_AMP) && obs->dual_rx &&
			(p0_mean > 1e-6f && p1_mean > 1e-6f) &&
			(p1_mean > 0.005f * p0_mean && p0_mean > 0.005f * p1_mean);

	s->is_ratio = use_ratio;

	radar_cf xcorr = 0;
	float xmag = 0.0f;

	for (int k = 0; k < RADAR_SUBCARRIERS; k++) {
		float a0 = cabsf(obs->h0[k]) / rms0;

		if (obs->dual_rx && p1_mean > 1e-6f) {
			float a1 = cabsf(obs->h1[k]) / rms1;

			s->amp[k] = 0.5f * (a0 + a1);
			radar_cf cc = obs->h1[k] * conjf(obs->h0[k]);

			xcorr += cc;
			xmag += cabsf(cc);
		} else {
			s->amp[k] = a0;
		}
	}
	if (obs->dual_rx && xmag > 1e-9f) {
		s->phase_deg = (float)(cargf(xcorr) * (180.0 / M_PI));
		s->coherence = clamp_f(cabsf(xcorr) / xmag, 0.0f, 1.0f);
	}

	if (use_ratio) {
		float reg = 0.15f * p0_mean + 1e-12f;
		float z_pwr = 0.0f;

		for (int k = 0; k < RADAR_SUBCARRIERS; k++) {
			float m0 = crealf(obs->h0[k] * conjf(obs->h0[k]));
			radar_cf r = (obs->h1[k] * conjf(obs->h0[k])) / (m0 + reg);

			s->z[k] = r;
			z_pwr += crealf(r * conjf(r));
		}
		float inv_rms = 1.0f / sqrtf(z_pwr / (float)RADAR_SUBCARRIERS + 1e-12f);

		for (int k = 0; k < RADAR_SUBCARRIERS; k++)
			s->z[k] *= inv_rms;
	} else {
		for (int k = 0; k < RADAR_SUBCARRIERS; k++)
			s->z[k] = s->amp[k];
	}
}

static struct radar_source *find_or_alloc_source(struct radar_doppler *d, const struct radar_csi_obs *obs)
{
	/* Separate pure constant-steering Beacons (type=0, subtype=8) from Probe Responses, Data,
	 * and Control frames so MU-MIMO/client-steered frames never contaminate a Beacon CSI track. */
	int is_bcn = (obs->have_ta && obs->fc_type == 0 && obs->fc_subtype == 8);

	if (obs->have_ta) {
		for (int i = 0; i < SRC_TABLE_CAP; i++) {
			struct radar_source *s = &d->srcs[i];

			if (s->used && s->have_ta && s->is_beacon == is_bcn &&
			    memcmp(s->ta, obs->ta, 6) == 0)
				return s;
		}
	} else {
		/* Cluster un-decoded VHT/HE/EHT frames by CFO (+-5 kHz). */
		int best_i = -1;
		float best_u = 5000.0f;

		for (int i = 0; i < SRC_TABLE_CAP; i++) {
			struct radar_source *s = &d->srcs[i];

			if (!s->used || s->have_ta || obs->t_s - s->last_s > 15.0)
				continue;
			float dcfo = fabsf(obs->cfo_hz - s->cfo_ema);

			if (dcfo < best_u) {
				best_u = dcfo;
				best_i = i;
			}
		}
		if (best_i >= 0)
			return &d->srcs[best_i];
	}

	int slot = -1;

	for (int i = 0; i < SRC_TABLE_CAP; i++) {
		if (!d->srcs[i].used) {
			slot = i;
			break;
		}
	}
	if (slot < 0) {
		/* Smart eviction: never evict an active high-frame AP for a 1-frame transient!
		 * Prefer stale (>6s) or lowest-frame non-locked slots first. */
		double worst = 1e18;

		for (int i = 0; i < SRC_TABLE_CAP; i++) {
			const struct radar_source *s = &d->srcs[i];
			double age = obs->t_s - s->last_s;
			double keep = (s->id == d->last_auto_id || s->id == d->cfg.target_source_id) ? 1e6 : 0.0;

			keep += (double)(s->frames > 200 ? 200 : s->frames) * 2.0;
			keep += s->is_beacon ? 80.0 : 0.0;
			keep -= (age > 0.0 ? age : 0.0) * 15.0;
			if (keep < worst) {
				worst = keep;
				slot = i;
			}
		}
	}
	struct radar_source *s = &d->srcs[slot];

	memset(s, 0, sizeof(*s));
	s->used = 1;
	s->id = d->next_id++;
	s->have_ta = obs->have_ta;
	s->is_beacon = is_bcn;
	s->first_s = obs->t_s;
	s->last_s = obs->t_s;
	s->snr_ema = obs->snr_db;
	s->rssi_ema = obs->rssi0_dbfs;
	s->cfo_ema = obs->cfo_hz;
	if (obs->have_ta) {
		memcpy(s->ta, obs->ta, 6);
		format_mac_label(obs->ta, is_bcn, s->label);
	} else {
		snprintf(s->label, sizeof(s->label), "OFDM(%+.0fkHz)", obs->cfo_hz * 1e-3f);
	}
	return s;
}

static float source_recent_fps(const struct radar_source *s, double now_s, double win_s)
{
	if (!s || s->count < 2)
		return 0.0f;
	int n_in = 0;
	double t_oldest = now_s;
	double t_cut = now_s - win_s;

	for (int k = 0; k < s->count; k++) {
		int idx = (s->head - 1 - k + SRC_RING_CAP) % SRC_RING_CAP;
		double t = s->ring[idx].t_s;

		if (t < t_cut)
			break;
		t_oldest = t;
		n_in++;
	}
	if (n_in < 2)
		return 0.0f;
	double span = now_s - t_oldest;

	if (span < 0.25)
		span = 0.25;
	return (float)(n_in - 1) / (float)span;
}

/* 6-pass power-iteration 1st principal component on weighted (M x D) real matrix R -> unit v[D]. */
static void power_iter_pc1(const float (*R)[VITALS_DIM], const float *w, int M, int D,
			   float v[VITALS_DIM], float proj[NUFFT_MAX_M])
{
	int best_d = 0;
	float best_e = -1.0f;

	for (int d = 0; d < D; d++) {
		float e = 0.0f;

		for (int m = 0; m < M; m++)
			e += w[m] * R[m][d] * R[m][d];
		if (e > best_e) {
			best_e = e;
			best_d = d;
		}
		v[d] = 0.0f;
	}
	v[best_d] = 1.0f;
	for (int it = 0; it < 6; it++) {
		for (int m = 0; m < M; m++) {
			float s = 0.0f;

			for (int d = 0; d < D; d++)
				s += R[m][d] * v[d];
			proj[m] = s;
		}
		float nrm2 = 0.0f;

		for (int d = 0; d < D; d++) {
			float acc = 0.0f;

			for (int m = 0; m < M; m++)
				acc += R[m][d] * (w[m] * proj[m]);
			v[d] = acc;
			nrm2 += acc * acc;
		}
		if (nrm2 < 1e-20f)
			break;
		float inv = 1.0f / sqrtf(nrm2);

		for (int d = 0; d < D; d++)
			v[d] *= inv;
	}
	for (int m = 0; m < M; m++) {
		float s = 0.0f;

		for (int d = 0; d < D; d++)
			s += R[m][d] * v[d];
		proj[m] = s;
	}
}

/* Irregular-time Hann DFT power spectrum of 1D real trace x[M] at frequencies freqs[nf]. */
static void nufft_1d_psd(const double *ts, const float *x, const float *w, int M,
			 const double *freqs, int nf, float *psd_out)
{
	double t0 = ts[0], wsum = 0.0;

	for (int m = 0; m < M; m++)
		wsum += (double)w[m];
	float inv_w2 = (float)(1.0 / (wsum * wsum + 1e-12));

	for (int b = 0; b < nf; b++) {
		double f = freqs[b];
		float sr = 0.0f, si = 0.0f;

		for (int m = 0; m < M; m++) {
			double ang = -TWO_PI * f * (ts[m] - t0);
			float wx = w[m] * x[m];

			sr += wx * (float)cos(ang);
			si += wx * (float)sin(ang);
		}
		psd_out[b] = (sr * sr + si * si) * inv_w2;
	}
}

/* Gather chronological indices of packets in [t0, now_s], subsampling evenly to <= max_m. */
static int gather_window(const struct radar_source *s, double t0, double now_s,
			 int *out_idx, int max_m)
{
	int tmp[SRC_RING_CAP];
	int n = 0;

	for (int k = s->count - 1; k >= 0; k--) {
		int idx = (s->head - 1 - k + SRC_RING_CAP) % SRC_RING_CAP;
		double t = s->ring[idx].t_s;

		if (t < t0 || t > now_s + 0.05)
			continue;
		tmp[n++] = idx;
	}
	if (n <= max_m) {
		memcpy(out_idx, tmp, (size_t)n * sizeof(int));
		return n;
	}
	for (int i = 0; i < max_m; i++)
		out_idx[i] = tmp[(i * n) / max_m];
	return max_m;
}

static float phase_dist_deg(float a, float b)
{
	float d = fmodf(a - b, 360.0f);

	if (d > 180.0f)
		d -= 360.0f;
	else if (d < -180.0f)
		d += 360.0f;
	return fabsf(d);
}

/* Return 1 if two source tracks come from the same physical AP/radio (same MAC, multi-SSID VAPs
 * sharing either the upper 5 or lower 5 MAC octets + crystal CFO, or nearly identical CFO + phase + SNR). */
static int same_physical_radio(const struct radar_source *a, const struct radar_source *b)
{
	if (a->have_ta && b->have_ta) {
		if (memcmp(a->ta, b->ta, 6) == 0)
			return 1;
		if ((memcmp(a->ta, b->ta, 5) == 0 || memcmp(a->ta + 1, b->ta + 1, 5) == 0) &&
		    fabsf(a->cfo_ema - b->cfo_ema) < 3500.0f)
			return 1;
	}
	if (fabsf(a->cfo_ema - b->cfo_ema) < 1800.0f &&
	    phase_dist_deg(a->phase_deg, b->phase_deg) < 16.0f &&
	    fabsf(a->snr_ema - b->snr_ema) < 5.0f)
		return 1;
	return 0;
}

static int was_monitored_id(const struct radar_doppler *d, int id)
{
	for (int i = 0; i < d->last_mon_n; i++) {
		if (d->last_mon_ids[i] == id)
			return 1;
	}
	return 0;
}

/* Direct Irregular-Time Complex DFT (NUFFT) + Hampel outlier rejection + condo-hardened motion detector. */
static void analyze_source(struct radar_doppler *d, const struct radar_config *cfg,
			   struct radar_source *s, double now_s,
			   float dopp_db_out[RADAR_DOPPLER_BINS], int want_spectrum,
			   int do_vitals, int coarse_mode)
{
	double span_hz = clamp_d((double)cfg->doppler_span_hz, 5.0, 100.0);
	double fs_slow = 2.0 * span_hz;
	double win_s = (double)RADAR_DOPPLER_BINS / fs_slow;	/* e.g. 2.56 s @ +-25 Hz, 1.28 s @ +-50 Hz */

	if (win_s < 1.28)
		win_s = 1.28;
	if (win_s > 6.4)
		win_s = 6.4;

	s->last_fps = source_recent_fps(s, now_s, 3.0);

	int idxs[NUFFT_MAX_M];
	double t0 = now_s - win_s;
	int M = gather_window(s, t0, now_s, idxs, NUFFT_MAX_M);

	if (M < 10) {
		s->motion_raw = 0.0f;
		s->motion_score *= 0.80f;
		s->motion_hits = 0;
		s->state = RADAR_STATE_STILL;
		s->peak_doppler_hz = 0.0f;
		s->peak_vel_ms = 0.0f;
		s->breath_bpm = 0.0f;
		s->breath_conf = 0.0f;
		s->breath_wave *= 0.80f;
		s->heart_bpm = 0.0f;
		s->heart_conf = 0.0f;
		if (want_spectrum && dopp_db_out) {
			for (int b = 0; b < RADAR_DOPPLER_BINS; b++)
				dopp_db_out[b] = -65.0f;
		}
		return;
	}

	/* 1. Compute initial Hann time weights and reject deep-fade / collision low-SNR outliers. */
	float wt[NUFFT_MAX_M];
	double t_first = s->ring[idxs[0]].t_s;
	double t_last = s->ring[idxs[M - 1]].t_s;
	double t_span = t_last - t_first;

	if (t_span < 0.85) {
		s->motion_raw = 0.0f;
		s->motion_score *= 0.80f;
		s->motion_hits = 0;
		s->state = RADAR_STATE_STILL;
		s->peak_doppler_hz = 0.0f;
		s->peak_vel_ms = 0.0f;
		s->breath_bpm = 0.0f;
		s->breath_conf = 0.0f;
		s->breath_wave *= 0.80f;
		s->heart_bpm = 0.0f;
		s->heart_conf = 0.0f;
		if (want_spectrum && dopp_db_out) {
			for (int b = 0; b < RADAR_DOPPLER_BINS; b++)
				dopp_db_out[b] = -65.0f;
		}
		return;
	}
	double w_sum0 = 0.0;

	for (int m = 0; m < M; m++) {
		const struct csi_sample *sm = &s->ring[idxs[m]];
		double u = (sm->t_s - t_first) / t_span;
		float hw = 0.5f * (1.0f - cosf((float)(TWO_PI * u)));

		if (hw < 0.05f)
			hw = 0.05f;
		/* Downweight packets whose SNR dropped sharply (>8 dB below EMA = collision/fade). */
		if (sm->snr_db < s->snr_ema - 8.0f)
			hw *= 0.1f;
		wt[m] = hw;
		w_sum0 += (double)hw;
	}

	/* 2. Pass 1 weighted complex mean per subcarrier + Hampel median-deviation outlier check. */
	float mean_r[RADAR_SUBCARRIERS], mean_i[RADAR_SUBCARRIERS];

	for (int sc = 0; sc < RADAR_SUBCARRIERS; sc++) {
		double mr = 0.0, mi = 0.0;

		for (int m = 0; m < M; m++) {
			float w = wt[m];

			mr += (double)(w * crealf(s->ring[idxs[m]].z[sc]));
			mi += (double)(w * cimagf(s->ring[idxs[m]].z[sc]));
		}
		mean_r[sc] = (float)(mr / (w_sum0 + 1e-12));
		mean_i[sc] = (float)(mi / (w_sum0 + 1e-12));
	}

	float dev[NUFFT_MAX_M], dev_sort[NUFFT_MAX_M];

	for (int m = 0; m < M; m++) {
		const struct csi_sample *sm = &s->ring[idxs[m]];
		float d2 = 0.0f;

		for (int sc = 0; sc < RADAR_SUBCARRIERS; sc++) {
			float dr = crealf(sm->z[sc]) - mean_r[sc];
			float di = cimagf(sm->z[sc]) - mean_i[sc];

			d2 += dr * dr + di * di;
		}
		dev[m] = sqrtf(d2 / (float)RADAR_SUBCARRIERS);
		dev_sort[m] = dev[m];
	}
	float dev_med = median_f(dev_sort, M);
	float hampel_thr = fmaxf(3.2f * dev_med, 0.12f);
	double w_sum = 0.0;

	for (int m = 0; m < M; m++) {
		if (dev[m] > hampel_thr)
			wt[m] *= 0.08f;
		w_sum += (double)wt[m];
	}

	/* Recompute clean mean after Hampel outlier suppression. */
	double tot_dc_pwr = 0.0, tot_dyn_pwr = 0.0;

	for (int sc = 0; sc < RADAR_SUBCARRIERS; sc++) {
		double mr = 0.0, mi = 0.0;

		for (int m = 0; m < M; m++) {
			float w = wt[m];

			mr += (double)(w * crealf(s->ring[idxs[m]].z[sc]));
			mi += (double)(w * cimagf(s->ring[idxs[m]].z[sc]));
		}
		mean_r[sc] = (float)(mr / (w_sum + 1e-12));
		mean_i[sc] = (float)(mi / (w_sum + 1e-12));
		tot_dc_pwr += (double)(mean_r[sc] * mean_r[sc] + mean_i[sc] * mean_i[sc]);
	}

	/* 3. Direct Irregular-Time Complex DFT (NUFFT) across all 128 signed Doppler bins.
	 *    Basis E[m][b] = wt[m] * exp(-j 2*pi * f_b * (t_m - now_s)) computed once via recurrence! */
	float (*er)[RADAR_DOPPLER_BINS] = d->er;
	float (*ei)[RADAR_DOPPLER_BINS] = d->ei;
	double df = fs_slow / (double)RADAR_DOPPLER_BINS;
	double f0 = -span_hz;

	for (int m = 0; m < M; m++) {
		double dt = s->ring[idxs[m]].t_s - now_s;
		double a0 = -TWO_PI * f0 * dt;
		double da = -TWO_PI * df * dt;
		float wr = wt[m] * (float)cos(a0);
		float wi = wt[m] * (float)sin(a0);
		float dwr = (float)cos(da);
		float dwi = (float)sin(da);

		for (int b = 0; b < RADAR_DOPPLER_BINS; b++) {
			er[m][b] = wr;
			ei[m][b] = wi;
			float nwr = wr * dwr - wi * dwi;
			float nwi = wr * dwi + wi * dwr;

			wr = nwr;
			wi = nwi;
		}
	}

	float spec_pwr[RADAR_DOPPLER_BINS] = { 0 };
	float inv_wsum2 = (float)(1.0 / (w_sum * w_sum + 1e-12));

	for (int sc = 0; sc < RADAR_SUBCARRIERS; sc++) {
		float dr_m[NUFFT_MAX_M], di_m[NUFFT_MAX_M];
		float mr = mean_r[sc], mi = mean_i[sc];

		for (int m = 0; m < M; m++) {
			radar_cf zv = s->ring[idxs[m]].z[sc];
			float dr = crealf(zv) - mr;
			float di = cimagf(zv) - mi;

			dr_m[m] = dr;
			di_m[m] = di;
			tot_dyn_pwr += (double)(wt[m] * (dr * dr + di * di)) / (w_sum + 1e-12);
		}
		for (int b = 0; b < RADAR_DOPPLER_BINS; b++) {
			float sr = 0.0f, si = 0.0f;

			for (int m = 0; m < M; m++) {
				float xr = dr_m[m], xi = di_m[m];
				float cr = er[m][b], ci = ei[m][b];

				sr += xr * cr - xi * ci;
				si += xr * ci + xi * cr;
			}
			spec_pwr[b] += (sr * sr + si * si) * inv_wsum2;
		}
	}

	/* 4. Combined Broadband + Narrowband Doppler motion metric with SNR-aware adaptive floor:
	 *    - Human walking on 5 GHz has broadband Doppler (torso + limbs, often aliased across
	 *      a 9.8 Hz beacon's +-4.9 Hz Nyquist), lifting the entire [2.5..f_nyq] band by +20..35 dB.
	 *    - Single-tone / high-FPS micro-Doppler produces a sharp narrowband peak above median.
	 *    - Measuring both against the source's SNR-aware quiet floor rejects quiet low-SNR condo
	 *      neighbors (10 dB AWGN) and <2.5 Hz DC/step skirts while scoring real walks 60-99 ACTIVE. */
	int dc_bin = RADAR_DOPPLER_BINS / 2;
	double dc_guard_hz = coarse_mode ? 1.8 : 2.0;
	double skirt_guard_hz = coarse_mode ? 2.2 : 2.5;
	int dc_guard = (int)ceil(dc_guard_hz / df);
	int skirt_guard = (int)ceil(skirt_guard_hz / df);

	if (dc_guard < 2)
		dc_guard = 2;
	if (dc_guard > 14)
		dc_guard = 14;
	if (skirt_guard < dc_guard)
		skirt_guard = dc_guard;

	/* Effective unaliased Nyquist for this source's actual arrival rate. */
	double f_eff = 0.45 * fmin(fs_slow, fmax((double)s->last_fps, 8.0));
	int max_off = (int)floor(f_eff / df);

	if (max_off < skirt_guard + 2)
		max_off = skirt_guard + 2;
	if (max_off > RADAR_DOPPLER_BINS / 2 - 1)
		max_off = RADAR_DOPPLER_BINS / 2 - 1;

	float peak_p = 0.0f;
	int peak_b = dc_bin;
	float band_vals[RADAR_DOPPLER_BINS], hi_vals[RADAR_DOPPLER_BINS];
	int n_band = 0, n_hi = 0;

	for (int b = 0; b < RADAR_DOPPLER_BINS; b++) {
		int off = abs(b - dc_bin);

		if (off >= dc_guard && off <= max_off) {
			float v = spec_pwr[b];

			band_vals[n_band++] = v;
			if (off >= skirt_guard)
				hi_vals[n_hi++] = v;
			/* Reject monotonically falling DC/step-change skirts leaking past dc_guard:
			 * a real narrowband Doppler peak must rise above the adjacent inner (DC-side) bin. */
			int b_in = (b > dc_bin) ? (b - 1) : (b + 1);

			if (v > spec_pwr[b_in] && v > peak_p) {
				peak_p = v;
				peak_b = b;
			}
		}
	}
	float med_p = n_band > 0 ? median_f(band_vals, n_band) : 1e-12f;
	float med_hi = n_hi > 0 ? median_f(hi_vals, n_hi) : med_p;
	float spec_prom = peak_p / (med_p + 1e-12f);

	/* Broadband dynamic RMS across [2.5..f_nyq] (robust median * N_band / ENBW_hann). */
	float bb_mod = (float)sqrt((double)med_hi * (double)n_band / (1.5 * (tot_dc_pwr + 1e-12)));
	/* Narrowband coherent peak modulation (for high-FPS / single-target Doppler tones). */
	float peak_mod = (float)sqrt((double)fmaxf(peak_p - 2.0f * med_p, 0.0f) / (tot_dc_pwr + 1e-12));
	float prom_gate = clamp_f((spec_prom - 4.5f) / 5.0f, 0.0f, 1.0f);
	float nb_mod = peak_mod * prom_gate;
	float eff_mod = fmaxf(bb_mod, nb_mod);

	/* Theoretical AWGN dynamic floor from this AP's measured L-LTF SNR so low-SNR distant
	 * condo APs (10-15 dB) never false-trigger on white noise, while a high-SNR AP that
	 * starts with someone already walking can never prime its floor onto the walking signal!
	 * Dual-RX CSI ratio (H1/H0) combines noise from both chains (~sqrt(2) higher RMS). */
	float awgn_scale = cfg->dual_rx ? 2.35f : 1.80f;
	float awgn_floor = (float)pow(10.0, -(double)clamp_f(s->snr_ema, 4.0f, 45.0f) / 20.0) * awgn_scale;
	float floor_cap = clamp_f(fmaxf(awgn_floor * 1.35f, 0.065f), 0.065f, 0.95f);

	if (!s->floor_primed) {
		s->quiet_floor = fminf(fmaxf(bb_mod, awgn_floor), floor_cap);
		s->floor_primed = 1;
	} else if (eff_mod < s->quiet_floor) {
		s->quiet_floor += (eff_mod - s->quiet_floor) * 0.08f;
	} else if (eff_mod < s->quiet_floor * 1.45f && eff_mod < floor_cap) {
		s->quiet_floor += (eff_mod - s->quiet_floor) * 0.005f;
	}
	/* Mode-specific calibration against live condo walk/desk recordings:
	 *  - Detail (vitals/micro): responsive to micro-Doppler without pegging ACTIVE on light typing.
	 *  - Range  (coarse room):  ignores typing/head turns (<0.14 eff_mod) and maps walking to 35-92%. */
	float floor_min = coarse_mode ? 0.085f : 0.040f;
	float floor_eff = clamp_f(fmaxf(s->quiet_floor, awgn_floor), floor_min, 0.95f);
	float excess = fmaxf(eff_mod - floor_eff * 1.65f, 0.0f);

	float sens = clamp_f(cfg->sensitivity, 0.25f, 4.0f);
	float gain_k = coarse_mode ? 2.4f : 3.6f;
	float raw_score = 100.0f * (1.0f - expf(-excess * gain_k * sens));

	/* Sustained confirmation hysteresis (0.5 s in Range, 0.3 s in Detail) before leaving STILL. */
	int hits_req = coarse_mode ? 5 : 3;

	if (raw_score >= 12.0f) {
		if (s->motion_hits < 10)
			s->motion_hits++;
	} else {
		s->motion_hits = 0;
	}
	float gated_score = (s->motion_hits >= hits_req || s->state >= RADAR_STATE_MICRO) ? raw_score : (raw_score * 0.20f);

	s->motion_raw = eff_mod;
	if (gated_score > s->motion_score)
		s->motion_score += (gated_score - s->motion_score) * 0.40f;
	else
		s->motion_score += (gated_score - s->motion_score) * 0.25f;
	s->motion_score = clamp_f(s->motion_score, 0.0f, 100.0f);

	int prev_state = s->state;

	if (s->motion_score >= 65.0f)
		s->state = RADAR_STATE_ACTIVE;
	else if (s->motion_score >= 30.0f)
		s->state = RADAR_STATE_MOTION;
	else if (s->motion_score >= 12.0f)
		s->state = RADAR_STATE_MICRO;
	else
		s->state = RADAR_STATE_STILL;

	if (peak_p > 0.0f && ((spec_prom >= 4.5f && s->motion_score >= 10.0f) ||
			      (spec_prom >= 2.8f && s->motion_score >= 30.0f))) {
		double delta = 0.0;

		if (peak_b > 1 && peak_b < RADAR_DOPPLER_BINS - 2) {
			double a = log((double)spec_pwr[peak_b - 1] + 1e-20);
			double b = log((double)spec_pwr[peak_b] + 1e-20);
			double c = log((double)spec_pwr[peak_b + 1] + 1e-20);
			double den = a - 2.0 * b + c;

			if (fabs(den) > 1e-9)
				delta = clamp_d(0.5 * (a - c) / den, -0.5, 0.5);
		}
		double f_peak = ((double)(peak_b - dc_bin) + delta) * df;
		double lambda_m = C_LIGHT_MPS / (cfg->freq_mhz * 1e6);

		s->peak_doppler_hz = (float)f_peak;
		s->peak_vel_ms = (float)(0.5 * f_peak * lambda_m);
	} else {
		s->peak_doppler_hz = 0.0f;
		s->peak_vel_ms = 0.0f;
	}

	if (s->state == RADAR_STATE_ACTIVE && prev_state != RADAR_STATE_ACTIVE &&
	    (s->last_bus_emit_s <= 0.0 || s->last_s - s->last_bus_emit_s >= 15.0)) {
		char det[128];

		s->last_bus_emit_s = s->last_s;
		snprintf(det, sizeof(det), "score=%.0f%% vel=%.2fm/s",
			 (double)s->motion_score, (double)s->peak_vel_ms);
		w1700k_event_emit("radar", "caution", "MOTION", "Wi-Fi CSI Motion", det,
				  (int)(cfg->freq_mhz + 0.5),
				  (s->rssi_ema > -128.0f && s->rssi_ema < 30.0f) ? (int)s->rssi_ema : -128);
	}

	/* Format spectrum in dB relative to static DC CSI power. */
	if (want_spectrum && dopp_db_out) {
		double ref_pwr = tot_dc_pwr + 1e-9;

		for (int b = 0; b < RADAR_DOPPLER_BINS; b++) {
			float db = (float)(10.0 * log10(((double)spec_pwr[b] + 1e-20) / ref_pwr));

			dopp_db_out[b] = clamp_f(db, -65.0f, 5.0f);
		}
	}

	/* 5. Coherent 52-Subcarrier PC1 Vitals Engine (active in Detail mode only):
	 *    - Respiration (5.4..34.8 BPM, 16 s window, linear-detrended PC1 + 5 s breath-hold gate)
	 *    - Resting Heart Rate (48..118 BPM, high-pass >0.75 Hz PC1, quiet high-SNR lock only) */
	int vitals_ran = 0;

	if (do_vitals && s->state <= RADAR_STATE_MICRO && now_s - s->first_s >= 7.0) {
		int bidx[NUFFT_MAX_M];
		int bm = gather_window(s, now_s - 16.0, now_s, bidx, NUFFT_MAX_M);

		if (bm >= 36) {
			double bt0 = s->ring[bidx[0]].t_s, bt1 = s->ring[bidx[bm - 1]].t_s;
			double bspan = bt1 - bt0;

			if (bspan >= 7.0) {
				vitals_ran = 1;
				float (*R)[VITALS_DIM] = d->R;
				float (*Rhp)[VITALS_DIM] = d->Rhp;
				double ts[NUFFT_MAX_M];
				float bw[NUFFT_MAX_M], v_pc[VITALS_DIM], proj[NUFFT_MAX_M];
				double bw_sum = 0.0, t_mean = 0.0;

				for (int m = 0; m < bm; m++) {
					ts[m] = s->ring[bidx[m]].t_s;
					double u = (ts[m] - bt0) / bspan;

					bw[m] = 0.5f * (1.0f - cosf((float)(TWO_PI * u)));
					bw_sum += (double)bw[m];
					t_mean += ts[m];
				}
				t_mean /= (double)bm;
				double w_tc2 = 0.0;

				for (int m = 0; m < bm; m++) {
					double tc = ts[m] - t_mean;

					w_tc2 += (double)bw[m] * tc * tc;
				}
				/* Build 104-dim real+imag CSI matrix and linearly detrend each channel. */
				for (int sc = 0; sc < RADAR_SUBCARRIERS; sc++) {
					double mr = 0.0, mi = 0.0;

					for (int m = 0; m < bm; m++) {
						radar_cf zv = s->ring[bidx[m]].z[sc];

						mr += (double)bw[m] * (double)crealf(zv);
						mi += (double)bw[m] * (double)cimagf(zv);
					}
					float fmr = (float)(mr / (bw_sum + 1e-12));
					float fmi = (float)(mi / (bw_sum + 1e-12));
					double slr = 0.0, sli = 0.0;

					for (int m = 0; m < bm; m++) {
						radar_cf zv = s->ring[bidx[m]].z[sc];
						double wtc = (double)bw[m] * (ts[m] - t_mean);

						slr += wtc * (double)(crealf(zv) - fmr);
						sli += wtc * (double)(cimagf(zv) - fmi);
					}
					float fslr = (float)(slr / (w_tc2 + 1e-12));
					float fsli = (float)(sli / (w_tc2 + 1e-12));

					for (int m = 0; m < bm; m++) {
						radar_cf zv = s->ring[bidx[m]].z[sc];
						float tc = (float)(ts[m] - t_mean);

						R[m][sc] = (crealf(zv) - fmr) - tc * fslr;
						R[m][RADAR_SUBCARRIERS + sc] = (cimagf(zv) - fmi) - tc * fsli;
					}
				}

				/* 5a. Respiration via PC1 + 5-second breath-hold gate. */
				power_iter_pc1(R, bw, bm, VITALS_DIM, v_pc, proj);

				/* Sign-stabilize PC1 eigenvector across frames so breath_wave never flips. */
				if (s->have_breath_pc1) {
					float dot = 0.0f;

					for (int d0 = 0; d0 < VITALS_DIM; d0++)
						dot += v_pc[d0] * s->breath_pc1_prev[d0];
					if (dot < 0.0f) {
						for (int d0 = 0; d0 < VITALS_DIM; d0++)
							v_pc[d0] = -v_pc[d0];
						for (int m = 0; m < bm; m++)
							proj[m] = -proj[m];
					}
				}
				memcpy(s->breath_pc1_prev, v_pc, sizeof(s->breath_pc1_prev));
				s->have_breath_pc1 = 1;

				double e_all = 0.0, e_rec = 0.0;
				int n_rec = 0;

				for (int m = 0; m < bm; m++)
					e_all += (double)proj[m] * (double)proj[m];
				double rms_all = sqrt(e_all / (double)bm + 1e-12);

				/* Smoothed recent instantaneous chest-displacement sample (~0.35 s tail). */
				double tail_sum = 0.0;
				int tail_n = 0;

				for (int m = bm - 1; m >= 0; m--) {
					if (bt1 - ts[m] > 0.35 && tail_n >= 1)
						break;
					tail_sum += (double)proj[m];
					tail_n++;
				}
				float raw_bw = (tail_n > 0 && rms_all > 1e-6)
					       ? clamp_f((float)(tail_sum / (double)tail_n) / (float)(rms_all * 2.2),
							 -1.0f, 1.0f)
					       : 0.0f;
				s->breath_wave += (raw_bw - s->breath_wave) * 0.45f;
				double m_rec = 0.0;

				for (int m = 0; m < bm; m++) {
					if (ts[m] >= bt1 - 5.0) {
						m_rec += (double)proj[m];
						n_rec++;
					}
				}
				if (n_rec >= 6) {
					m_rec /= (double)n_rec;
					for (int m = 0; m < bm; m++) {
						if (ts[m] >= bt1 - 5.0) {
							double d0 = (double)proj[m] - m_rec;

							e_rec += d0 * d0;
						}
					}
				}
				double rms_rec = n_rec >= 6 ? sqrt(e_rec / (double)n_rec) : rms_all;

				double br_freqs[BR_BINS], bg_freqs[BG_BINS];
				float br_psd[BR_BINS], bg_psd[BG_BINS];

				for (int b = 0; b < BR_BINS; b++)
					br_freqs[b] = 0.09 + 0.49 * (double)b / (double)(BR_BINS - 1);
				for (int b = 0; b < BG_BINS; b++)
					bg_freqs[b] = 2.20 + 1.60 * (double)b / (double)(BG_BINS - 1);

				nufft_1d_psd(ts, proj, bw, bm, br_freqs, BR_BINS, br_psd);
				nufft_1d_psd(ts, proj, bw, bm, bg_freqs, BG_BINS, bg_psd);

				int b_best = 0;
				float b_peak = br_psd[0];

				for (int b = 1; b < BR_BINS; b++) {
					if (br_psd[b] > b_peak) {
						b_peak = br_psd[b];
						b_best = b;
					}
				}
				float br_sort[BR_BINS];

				memcpy(br_sort, br_psd, sizeof(br_psd));
				float br_med = median_f(br_sort, BR_BINS);
				float bg_med = median_f(bg_psd, BG_BINS);
				float br_prom = b_peak / (br_med + 1e-12f);
				float br_bg = b_peak / (bg_med + 1e-12f);

				/* Require active breathing in last 5 s (fast breath-hold drop) + clean SNR. */
				if (rms_rec >= 0.25 * rms_all && br_prom >= 6.0f && br_bg >= 10.0f) {
					double fb = br_freqs[b_best];

					if (b_best > 0 && b_best < BR_BINS - 1) {
						double a = log((double)br_psd[b_best - 1] + 1e-20);
						double b0 = log((double)br_psd[b_best] + 1e-20);
						double c = log((double)br_psd[b_best + 1] + 1e-20);
						double den = a - 2.0 * b0 + c;

						if (fabs(den) > 1e-9)
							fb += clamp_d(0.5 * (a - c) / den, -0.5, 0.5) *
							      (br_freqs[1] - br_freqs[0]);
					}
					float new_bpm = (float)(fb * 60.0);

					if (s->breath_bpm > 0.0f && fabsf(new_bpm - s->breath_bpm) < 4.5f)
						s->breath_bpm += (new_bpm - s->breath_bpm) * 0.35f;
					else
						s->breath_bpm = new_bpm;
					s->breath_conf = clamp_f((br_prom - 5.0f) / 20.0f, 0.0f, 1.0f);
				} else {
					s->breath_conf *= (rms_rec < 0.25 * rms_all) ? 0.55f : 0.78f;
					if (s->breath_conf < 0.05f) {
						s->breath_bpm = 0.0f;
						s->breath_conf = 0.0f;
					}
				}

				/* 5b. Resting Heart Rate (48..118 BPM) via high-pass (>0.75 Hz) PC1.
				 *     Only active when STILL with clean high-SNR local AP. */
				if (s->state == RADAR_STATE_STILL && s->snr_ema >= 22.0f &&
				    s->coherence >= 0.65f && bm >= 48 && bspan >= 9.0) {
					const double inv_2sig2 = 0.5 / (0.28 * 0.28);

					for (int i = 0; i < bm; i++) {
						float lp[VITALS_DIM] = { 0 };
						double wtot = 0.0;

						for (int j = 0; j < bm; j++) {
							double dt = ts[i] - ts[j];

							if (dt < -1.1 || dt > 1.1)
								continue;
							float g = (float)exp(-dt * dt * inv_2sig2);

							wtot += (double)g;
							for (int d0 = 0; d0 < VITALS_DIM; d0++)
								lp[d0] += g * R[j][d0];
						}
						float inv_wt = (float)(1.0 / (wtot + 1e-12));

						for (int d0 = 0; d0 < VITALS_DIM; d0++)
							Rhp[i][d0] = R[i][d0] - lp[d0] * inv_wt;
					}
					power_iter_pc1(Rhp, bw, bm, VITALS_DIM, v_pc, proj);

					double hr_freqs[HR_BINS];
					float hr_psd[HR_BINS], hr_bg_psd[BG_BINS];

					for (int b = 0; b < HR_BINS; b++)
						hr_freqs[b] = 0.80 + 1.16 * (double)b / (double)(HR_BINS - 1);
					nufft_1d_psd(ts, proj, bw, bm, hr_freqs, HR_BINS, hr_psd);
					nufft_1d_psd(ts, proj, bw, bm, bg_freqs, BG_BINS, hr_bg_psd);

					int h_best = 0;
					float h_peak = hr_psd[0];

					for (int b = 1; b < HR_BINS; b++) {
						if (hr_psd[b] > h_peak) {
							h_peak = hr_psd[b];
							h_best = b;
						}
					}
					float hr_sort[HR_BINS];

					memcpy(hr_sort, hr_psd, sizeof(hr_psd));
					float hr_med = median_f(hr_sort, HR_BINS);
					float hbg_med = median_f(hr_bg_psd, BG_BINS);
					float hr_prom = h_peak / (hr_med + 1e-12f);
					float hr_bg = h_peak / (hbg_med + 1e-12f);

					if (hr_prom >= 4.2f && hr_bg >= 2.5f) {
						double fh = hr_freqs[h_best];

						if (h_best > 0 && h_best < HR_BINS - 1) {
							double a = log((double)hr_psd[h_best - 1] + 1e-20);
							double b0 = log((double)hr_psd[h_best] + 1e-20);
							double c = log((double)hr_psd[h_best + 1] + 1e-20);
							double den = a - 2.0 * b0 + c;

							if (fabs(den) > 1e-9)
								fh += clamp_d(0.5 * (a - c) / den, -0.5, 0.5) *
								      (hr_freqs[1] - hr_freqs[0]);
						}
						float new_hr = (float)(fh * 60.0);

						if (s->heart_bpm > 0.0f && fabsf(new_hr - s->heart_bpm) < 12.0f)
							s->heart_bpm += (new_hr - s->heart_bpm) * 0.25f;
						else
							s->heart_bpm = new_hr;
						s->heart_conf = clamp_f((hr_prom - 3.6f) / 7.5f, 0.0f, 1.0f);
					} else {
						s->heart_conf *= 0.85f;
						if (s->heart_conf < 0.08f) {
							s->heart_bpm = 0.0f;
							s->heart_conf = 0.0f;
						}
					}
				} else {
					s->heart_conf *= 0.70f;
					if (s->heart_conf < 0.08f) {
						s->heart_bpm = 0.0f;
						s->heart_conf = 0.0f;
					}
				}
			}
		}
	}
	if (!vitals_ran) {
		if (do_vitals) {
			s->breath_conf *= 0.70f;
			if (s->breath_conf < 0.05f) {
				s->breath_bpm = 0.0f;
				s->breath_conf = 0.0f;
			}
			if (s->state <= RADAR_STATE_MICRO) {
				/* Gentle warmup slow-variation sample from recent subcarrier CSI delta. */
				double dsum = 0.0;
				int tn = 0;

				for (int m = M - 1; m >= 0 && tn < 4; m--, tn++) {
					const struct csi_sample *sm = &s->ring[idxs[m]];

					for (int sc = 0; sc < RADAR_SUBCARRIERS; sc++)
						dsum += (double)(crealf(sm->z[sc]) - mean_r[sc]) +
							(double)(cimagf(sm->z[sc]) - mean_i[sc]);
				}
				double scale = sqrt(tot_dyn_pwr / (double)RADAR_SUBCARRIERS + 1e-6) * 2.5;
				float w_est = (tn > 0 && scale > 1e-6)
					      ? clamp_f((float)(dsum / ((double)tn * (double)RADAR_SUBCARRIERS * scale)),
							-1.0f, 1.0f)
					      : 0.0f;
				s->breath_wave += (w_est - s->breath_wave) * 0.35f;
			} else {
				s->breath_wave *= 0.70f;
			}
			s->heart_conf *= 0.65f;
			if (s->heart_conf < 0.08f) {
				s->heart_bpm = 0.0f;
				s->heart_conf = 0.0f;
			}
		} else {
			s->breath_bpm = 0.0f;
			s->breath_conf = 0.0f;
			s->breath_wave = 0.0f;
			s->have_breath_pc1 = 0;
			s->heart_bpm = 0.0f;
			s->heart_conf = 0.0f;
		}
	}
	(void)tot_dyn_pwr;
}

/* ---- Public API ------------------------------------------------------------------------------- */

struct radar_doppler *radar_doppler_new(void)
{
	struct radar_doppler *d = calloc(1, sizeof(*d));

	if (!d)
		return NULL;
	pthread_mutex_init(&d->lock, NULL);
	d->next_id = 1;
	d->last_auto_id = -1;
	d->cfg.band = 1;
	d->cfg.channel = 36;
	d->cfg.freq_mhz = 5180.0;
	d->cfg.dual_rx = 1;
	d->cfg.csi_mode = RADAR_CSI_AUTO;
	d->cfg.doppler_span_hz = 25.0f;
	d->cfg.sensitivity = 1.0f;
	d->cfg.target_source_id = -1;
	return d;
}

void radar_doppler_free(struct radar_doppler *d)
{
	if (!d)
		return;
	pthread_mutex_destroy(&d->lock);
	free(d);
}

void radar_doppler_reset(struct radar_doppler *d)
{
	if (!d)
		return;
	pthread_mutex_lock(&d->lock);
	memset(d->srcs, 0, sizeof(d->srcs));
	d->last_auto_id = -1;
	d->last_mon_n = 0;
	d->hist_n = 0;
	memset(d->motion_hist, 0, sizeof(d->motion_hist));
	pthread_mutex_unlock(&d->lock);
}

void radar_doppler_set_config(struct radar_doppler *d, const struct radar_config *cfg)
{
	if (!d || !cfg)
		return;
	pthread_mutex_lock(&d->lock);
	d->cfg = *cfg;
	pthread_mutex_unlock(&d->lock);
}

void radar_doppler_push(struct radar_doppler *d, const struct radar_csi_obs *obs)
{
	if (!d || !obs)
		return;
	pthread_mutex_lock(&d->lock);
	struct radar_source *s = find_or_alloc_source(d, obs);

	if (s) {
		struct csi_sample samp;

		build_csi_sample(obs, d->cfg.csi_mode, &samp);
		s->ring[s->head] = samp;
		s->head = (s->head + 1) % SRC_RING_CAP;
		if (s->count < SRC_RING_CAP)
			s->count++;
		s->frames++;
		s->last_s = obs->t_s;
		s->snr_ema += (obs->snr_db - s->snr_ema) * 0.1f;
		s->rssi_ema += (obs->rssi0_dbfs - s->rssi_ema) * 0.1f;
		s->cfo_ema += (obs->cfo_hz - s->cfo_ema) * 0.05f;
		s->phase_deg = samp.phase_deg;
		s->coherence = samp.coherence;
		memcpy(s->last_amp, samp.amp, sizeof(s->last_amp));
		for (int k = 0; k < RADAR_SUBCARRIERS; k++)
			s->last_phase[k] = samp.is_ratio ? (float)(cargf(samp.z[k]) * (180.0 / M_PI)) : 0.0f;
	}
	pthread_mutex_unlock(&d->lock);
}

void radar_doppler_compute(struct radar_doppler *d, double now_s, struct radar_frame *out)
{
	if (!d || !out)
		return;
	memset(out, 0, sizeof(*out));
	for (int b = 0; b < RADAR_DOPPLER_BINS; b++)
		out->doppler_db[b] = -65.0f;

	pthread_mutex_lock(&d->lock);
	struct radar_config cfg = d->cfg;

	out->seq = ++d->frame_seq;
	out->band = cfg.band;
	out->channel = cfg.channel;
	out->freq_mhz = cfg.freq_mhz;
	out->dual_rx = cfg.dual_rx;
	out->sense_mode = cfg.sense_mode;
	double span_hz = clamp_d((double)cfg.doppler_span_hz, 5.0, 100.0);

	out->doppler_span_hz = (float)span_hz;
	out->max_vel_ms = cfg.freq_mhz > 0.0
			  ? (float)(0.5 * span_hz * (C_LIGHT_MPS / (cfg.freq_mhz * 1e6)))
			  : 0.0f;
	out->locked_source_id = cfg.target_source_id;
	out->active_source_id = -1;
	snprintf(out->source_label, sizeof(out->source_label), "Waiting...");
	snprintf(out->zone_label, sizeof(out->zone_label), "QUIET");

	/* Expire stale sources and pick Slot #0 (primary local illuminator). */
	int mon_idx[RADAR_MAX_MONITORED];
	int mon_id[RADAR_MAX_MONITORED];
	int n_mon = 0;
	int best_idx = -1, best_id = -1;
	double best_rank = -1e9;

	for (int i = 0; i < SRC_TABLE_CAP; i++) {
		struct radar_source *s = &d->srcs[i];

		if (!s->used)
			continue;
		if (now_s - s->last_s > SRC_EXPIRE_S) {
			s->used = 0;
			continue;
		}
		s->last_fps = source_recent_fps(s, now_s, 3.0);
		if (cfg.target_source_id >= 0 && s->id == cfg.target_source_id) {
			best_idx = i;
			best_id = s->id;
			best_rank = 1e9;
			continue;
		}
		if (cfg.target_source_id < 0 && now_s - s->last_s <= 5.0 && s->count >= 6) {
			double snr_term = clamp_d((double)s->snr_ema - 8.0, 0.0, 18.0) * 3.0;
			double coh_term = (double)s->coherence * 25.0;
			double fps_term = fmin((double)s->last_fps, 40.0) * 0.9;
			double bcn_bonus = s->is_beacon ? 35.0 : (s->have_ta ? 10.0 : -25.0);
			double hyst = (s->id == d->last_auto_id) ? 18.0 : 0.0;
			double rank = snr_term + coh_term + fps_term + bcn_bonus + hyst;

			if (rank > best_rank) {
				best_rank = rank;
				best_idx = i;
				best_id = s->id;
			}
		}
	}

	if (best_idx >= 0) {
		mon_idx[n_mon] = best_idx;
		mon_id[n_mon] = best_id;
		n_mon++;
	}

	/* In Range mode, greedily auto-select up to RADAR_MAX_MONITORED spatially diverse physical AP
	 * Beacons (deduplicating co-located multi-SSID VAPs). Strictly Beacon-only so mobile clients,
	 * dynamic TX beamforming, and undecoded MU-MIMO DATA clusters never inject false motion. */
	if (cfg.sense_mode == RADAR_MODE_RANGE && n_mon > 0) {
		while (n_mon < RADAR_MAX_MONITORED) {
			int pick_i = -1;
			double pick_rk = -1e9;

			for (int i = 0; i < SRC_TABLE_CAP; i++) {
				const struct radar_source *s = &d->srcs[i];

				if (!s->used || !s->have_ta || !s->is_beacon ||
				    now_s - s->last_s > 6.0 || s->count < 6)
					continue;
				if (s->last_fps < 1.8f || s->snr_ema < 14.0f || s->coherence < 0.55f)
					continue;
				int dup = 0;
				float min_ang = 180.0f;

				for (int m = 0; m < n_mon; m++) {
					const struct radar_source *sel = &d->srcs[mon_idx[m]];

					if (mon_idx[m] == i || same_physical_radio(s, sel)) {
						dup = 1;
						break;
					}
					float ad = phase_dist_deg(s->phase_deg, sel->phase_deg);

					if (ad < min_ang)
						min_ang = ad;
				}
				if (dup)
					continue;

				double base = clamp_d((double)s->snr_ema - 8.0, 0.0, 20.0) * 2.2 +
					      (double)s->coherence * 22.0 +
					      fmin((double)s->last_fps, 12.0) * 1.6;
				double ang_bonus = ((double)min_ang / 180.0) * 32.0;
				double hyst = was_monitored_id(d, s->id) ? 14.0 : 0.0;
				double rk = base + ang_bonus + hyst;

				if (rk > pick_rk) {
					pick_rk = rk;
					pick_i = i;
				}
			}
			if (pick_i < 0)
				break;
			mon_idx[n_mon] = pick_i;
			mon_id[n_mon] = d->srcs[pick_i].id;
			n_mon++;
		}
	}

	/* Snapshot monitored source(s) under lock, release lock, and run NUFFT lock-free. */
	for (int m = 0; m < n_mon; m++)
		d->work_set[m] = d->srcs[mon_idx[m]];
	pthread_mutex_unlock(&d->lock);

	int is_range = (cfg.sense_mode == RADAR_MODE_RANGE);

	for (int m = 0; m < n_mon; m++)
		analyze_source(d, &cfg, &d->work_set[m], now_s,
			       d->work_dopp[m], 1,
			       (!is_range && m == 0) ? 1 : 0,
			       is_range);

	pthread_mutex_lock(&d->lock);
	struct radar_source *best = NULL;
	struct radar_source *hottest = NULL;
	int best_m = -1, hottest_m = -1;
	int actual_mon = 0, mon_active = 0;
	int actual_ids[RADAR_MAX_MONITORED];
	float top1_mot = 0.0f, top2_mot = 0.0f, top1_raw = 0.0f;

	for (int m = 0; m < n_mon; m++) {
		int idx = mon_idx[m];

		if (!d->srcs[idx].used || d->srcs[idx].id != mon_id[m])
			continue;
		struct radar_source *dst = &d->srcs[idx];
		const struct radar_source *w = &d->work_set[m];

		dst->motion_score = w->motion_score;
		dst->motion_raw = w->motion_raw;
		dst->quiet_floor = w->quiet_floor;
		dst->floor_primed = w->floor_primed;
		dst->motion_hits = w->motion_hits;
		dst->state = w->state;
		dst->peak_doppler_hz = w->peak_doppler_hz;
		dst->peak_vel_ms = w->peak_vel_ms;
		dst->breath_bpm = w->breath_bpm;
		dst->breath_conf = w->breath_conf;
		dst->breath_wave = w->breath_wave;
		memcpy(dst->breath_pc1_prev, w->breath_pc1_prev, sizeof(dst->breath_pc1_prev));
		dst->have_breath_pc1 = w->have_breath_pc1;
		dst->heart_bpm = w->heart_bpm;
		dst->heart_conf = w->heart_conf;
		dst->last_fps = w->last_fps;

		actual_ids[actual_mon++] = dst->id;
		if (!best) {
			best = dst;
			best_m = m;
			hottest = dst;
			hottest_m = m;
			top1_mot = dst->motion_score;
			top1_raw = dst->motion_raw;
		} else if (dst->motion_score > top1_mot) {
			top2_mot = top1_mot;
			top1_mot = dst->motion_score;
			top1_raw = dst->motion_raw;
			hottest = dst;
			hottest_m = m;
		} else if (dst->motion_score > top2_mot) {
			top2_mot = dst->motion_score;
		}
		if (dst->motion_score >= 12.0f)
			mon_active++;
	}

	d->last_mon_n = actual_mon;
	for (int m = 0; m < actual_mon; m++)
		d->last_mon_ids[m] = actual_ids[m];

	out->monitored_count = actual_mon;
	out->monitored_active = mon_active;

	if (best) {
		int spec_m = (is_range && hottest_m >= 0) ? hottest_m : best_m;

		if (spec_m >= 0)
			memcpy(out->doppler_db, d->work_dopp[spec_m], sizeof(out->doppler_db));
		if (cfg.target_source_id < 0)
			d->last_auto_id = best->id;
		out->active_source_id = best->id;
		memcpy(out->source_label, best->label, sizeof(out->source_label));
		out->source_label[sizeof(out->source_label) - 1] = '\0';
		out->source_fps = best->last_fps;
		out->source_snr_db = best->snr_ema;
		out->source_rssi_dbfs = best->rssi_ema;
		out->phase_deg = best->phase_deg;
		out->coherence = best->coherence;
		if (best->count > 0) {
			int last_i = (best->head - 1 + SRC_RING_CAP) % SRC_RING_CAP;

			out->csi_mode = best->ring[last_i].is_ratio ? RADAR_CSI_RATIO : RADAR_CSI_AMP;
		}
		memcpy(out->csi_amp, best->last_amp, sizeof(out->csi_amp));
		memcpy(out->csi_phase_deg, best->last_phase, sizeof(out->csi_phase_deg));

		if (!is_range) {
			out->motion_score = best->motion_score;
			out->motion_raw = best->motion_raw;
			out->state = best->state;
			out->peak_doppler_hz = best->peak_doppler_hz;
			out->peak_vel_ms = best->peak_vel_ms;
			out->breath_bpm = best->breath_bpm;
			out->breath_conf = best->breath_conf;
			out->breath_wave = best->breath_wave;
			out->heart_bpm = best->heart_bpm;
			out->heart_conf = best->heart_conf;
			snprintf(out->zone_label, sizeof(out->zone_label),
				 best->state == RADAR_STATE_STILL ? "DETAIL · STILL" : "DETAIL · CLOSE");
		} else {
			/* Multi-AP Range Fusion:
			 *  - >=2 distinct APs active => strong coincident LOCAL/BROAD room motion
			 *  - 1 AP active             => directional SECTOR motion (mildly damped vs neighbor)
			 *  - 0 APs active            => QUIET across all monitored corridors */
			float fused = top1_mot;

			if (actual_mon >= 2 && mon_active >= 2) {
				fused = clamp_f(top1_mot * 0.75f + top2_mot * 0.45f, top1_mot, 100.0f);
				snprintf(out->zone_label, sizeof(out->zone_label),
					 "LOCAL (%d/%d APs)", mon_active, actual_mon);
			} else if (actual_mon >= 2 && mon_active == 1) {
				fused = top1_mot * 0.85f;
				snprintf(out->zone_label, sizeof(out->zone_label),
					 "SECTOR (1/%d APs)", actual_mon);
			} else if (mon_active >= 1) {
				snprintf(out->zone_label, sizeof(out->zone_label), "ACTIVE (1/1 AP)");
			} else {
				fused = (actual_mon >= 2) ? (top1_mot * 0.65f) : top1_mot;
				snprintf(out->zone_label, sizeof(out->zone_label),
					 "QUIET (%d AP%s)", actual_mon, actual_mon == 1 ? "" : "s");
			}
			out->motion_score = clamp_f(fused, 0.0f, 100.0f);
			out->motion_raw = top1_raw;
			if (out->motion_score >= 65.0f)
				out->state = RADAR_STATE_ACTIVE;
			else if (out->motion_score >= 30.0f)
				out->state = RADAR_STATE_MOTION;
			else if (out->motion_score >= 12.0f)
				out->state = RADAR_STATE_MICRO;
			else
				out->state = RADAR_STATE_STILL;
			if (hottest) {
				out->peak_doppler_hz = hottest->peak_doppler_hz;
				out->peak_vel_ms = hottest->peak_vel_ms;
			}
			out->breath_bpm = 0.0f;
			out->breath_conf = 0.0f;
			out->breath_wave = 0.0f;
			out->heart_bpm = 0.0f;
			out->heart_conf = 0.0f;
		}
	}

	if (d->hist_n < RADAR_HIST_LEN) {
		d->motion_hist[d->hist_n++] = out->motion_score;
	} else {
		memmove(d->motion_hist, d->motion_hist + 1, (RADAR_HIST_LEN - 1) * sizeof(float));
		d->motion_hist[RADAR_HIST_LEN - 1] = out->motion_score;
	}
	out->hist_n = d->hist_n;
	memcpy(out->motion_hist, d->motion_hist, (size_t)d->hist_n * sizeof(float));

	struct radar_source_info *all_srcs = d->all_srcs_buf;
	int ns = 0;

	for (int i = 0; i < SRC_TABLE_CAP; i++) {
		const struct radar_source *s = &d->srcs[i];

		if (!s->used)
			continue;
		struct radar_source_info *dst = &all_srcs[ns++];

		dst->id = s->id;
		memcpy(dst->label, s->label, sizeof(dst->label));
		dst->label[sizeof(dst->label) - 1] = '\0';
		dst->have_ta = s->have_ta;
		dst->frames = s->frames;
		dst->fps = s->last_fps;
		dst->snr_db = s->snr_ema;
		dst->rssi_dbfs = s->rssi_ema;
		dst->cfo_hz = s->cfo_ema;
		dst->motion_score = s->motion_score;
		dst->state = s->state;
		dst->peak_doppler_hz = s->peak_doppler_hz;
		dst->peak_vel_ms = s->peak_vel_ms;
		dst->breath_bpm = s->breath_bpm;
		dst->breath_conf = s->breath_conf;
		dst->heart_bpm = s->heart_bpm;
		dst->heart_conf = s->heart_conf;
		dst->phase_deg = s->phase_deg;
		dst->coherence = s->coherence;
		dst->age_s = now_s - s->last_s;
		dst->monitored = was_monitored_id(d, s->id);
	}
	/* Sort monitored APs to top, then descending by condo quality (beacon + SNR + coherence + fps). */
	for (int i = 1; i < ns; i++) {
		struct radar_source_info tmp = all_srcs[i];
		int bcn_t = (tmp.have_ta && !strstr(tmp.label, " D"));
		double rk_t = (tmp.monitored ? 500.0 : 0.0) +
			      clamp_d(tmp.snr_db - 8.0, 0, 18) * 3.0 + tmp.coherence * 25.0 +
			      fmin(tmp.fps, 40.0) * 0.9 + (bcn_t ? 35.0 : (tmp.have_ta ? 10.0 : -25.0));
		int j = i - 1;

		while (j >= 0) {
			int bcn_j = (all_srcs[j].have_ta && !strstr(all_srcs[j].label, " D"));
			double rk_j = (all_srcs[j].monitored ? 500.0 : 0.0) +
				      clamp_d(all_srcs[j].snr_db - 8.0, 0, 18) * 3.0 +
				      all_srcs[j].coherence * 25.0 + fmin(all_srcs[j].fps, 40.0) * 0.9 +
				      (bcn_j ? 35.0 : (all_srcs[j].have_ta ? 10.0 : -25.0));

			if (rk_j >= rk_t)
				break;
			all_srcs[j + 1] = all_srcs[j];
			j--;
		}
		all_srcs[j + 1] = tmp;
	}
	if (ns > RADAR_MAX_SOURCES)
		ns = RADAR_MAX_SOURCES;
	memcpy(out->sources, all_srcs, (size_t)ns * sizeof(struct radar_source_info));
	out->n_sources = ns;
	pthread_mutex_unlock(&d->lock);
}
