/* SPDX-License-Identifier: MIT */
/* W1700K Wi-Fi / OFDM Micro-Doppler & Motion Sensing daemon (w1700k-radard).
 *
 * Extracts coherent dual-RX (RX0 & RX1) 52-subcarrier 802.11 L-LTF Channel State Information
 * (CSI) from ambient 2.4 / 5 / 6 GHz OFDM Wi-Fi frames (legacy a/g, HT, VHT, HE, EHT), cancels
 * common TX/RX LO & timing jitter via coherent CSI ratio H1*conj(H0)/(|H0|^2+eps), and produces:
 *   - Real-time signed Micro-Doppler Spectrogram (Hz & m/s)
 *   - Motion score (0..100) and state (STILL / MICRO / MOTION / ACTIVE)
 *   - Low-frequency respiration / micro-motion rate (BPM)
 *   - Per-transmitter illuminator list (decoded MAC TA + CFO-clustered VHT/HE sources)
 *   - Live 52-subcarrier CSI amplitude & inter-antenna differential phase profile
 */
#ifndef W1700K_RADAR_H
#define W1700K_RADAR_H

#include <complex.h>
#include <stddef.h>
#include <stdint.h>

typedef float complex radar_cf;

#define RADAR_DEFAULT_PORT      57023
#define RADAR_SLICE_BYTES       8192
#define RADAR_SLICE_WORDS       2048
#define RADAR_RAW_FS_HZ         40000000.0	/* 40 Msps dual-RX (bw=0) -> /2 HB -> 20 Msps OFDM */
#define RADAR_OFDM_FS_HZ        20000000.0
#define RADAR_SUBCARRIERS       52		/* L-LTF active tones: k = -26..-1, +1..+26 */
#define RADAR_DOPPLER_BINS      128		/* Signed STFT bins: -fs_slow/2 .. +fs_slow/2 */
#define RADAR_HIST_LEN          120		/* ~12 s motion score history at 10 Hz */
#define RADAR_MAX_SOURCES       24		/* Tracked APs / transmitters exported */
#define RADAR_MAX_MONITORED     6		/* Max spatially diverse APs tracked simultaneously in Range mode */

enum radar_sense_mode {
	RADAR_MODE_DETAIL = 0,	/* Single best local AP: micro-motion, breathing & heart rate */
	RADAR_MODE_RANGE  = 1,	/* Multi-AP spatial diversity: coarse broad-area & coincidence sensing */
};

enum radar_motion_state {
	RADAR_STATE_STILL  = 0,
	RADAR_STATE_MICRO  = 1,
	RADAR_STATE_MOTION = 2,
	RADAR_STATE_ACTIVE = 3,
};

enum radar_csi_mode {
	RADAR_CSI_AUTO   = 0,	/* Coherent RX1/RX0 ratio when dual-RX active, else normalized |H0| */
	RADAR_CSI_RATIO  = 1,	/* Force coherent dual-RX ratio */
	RADAR_CSI_AMP    = 2,	/* Force amplitude-only (useful for comparison / single-RX) */
};

/* One extracted 802.11 OFDM L-LTF CSI observation. */
struct radar_csi_obs {
	double t_s;			/* Monotonic capture timestamp in seconds */
	uint8_t ta[6];			/* Decoded Transmitter Address (if have_ta == 1) */
	int have_ta;
	uint8_t fc_type;		/* 802.11 frame type (0=mgmt, 1=ctrl, 2=data) */
	uint8_t fc_subtype;
	uint8_t is_ht_vht_he;		/* 1 if non-legacy (HT/VHT/HE/EHT) */
	uint16_t l_length;		/* L-SIG length */
	float snr_db;			/* L-LTF subcarrier SNR */
	float rssi0_dbfs;
	float rssi1_dbfs;
	float cfo_hz;
	int dual_rx;
	radar_cf h0[RADAR_SUBCARRIERS];	/* Complex CSI path 0 (k = -26..-1, +1..+26) */
	radar_cf h1[RADAR_SUBCARRIERS];	/* Complex CSI path 1 (if dual_rx) */
};

/* Summary of one detected Wi-Fi illuminator / transmitter. */
struct radar_source_info {
	int id;
	char label[24];			/* "AA:BB:CC:DD:EE:FF" or "OFDM(+12kHz)" or "ALL" */
	int have_ta;
	uint64_t frames;
	float fps;			/* Recent packet arrival rate (Hz) */
	float snr_db;
	float rssi_dbfs;
	float cfo_hz;
	float motion_score;
	int state;
	float peak_doppler_hz;
	float peak_vel_ms;
	float breath_bpm;
	float breath_conf;
	float heart_bpm;
	float heart_conf;
	float phase_deg;
	float coherence;
	double age_s;
	int monitored;			/* 1 if included in auto-selected spatial diversity set */
};

/* Real-time telemetry frame broadcast over SSE (~10 Hz) and exposed via /api/status. */
struct radar_frame {
	uint64_t seq;
	uint64_t wall_ms;
	int band;			/* 0=2.4G, 1=5G, 2=6G */
	int channel;			/* Wi-Fi channel number */
	double freq_mhz;		/* Center LO frequency in MHz */
	int dual_rx;
	int csi_mode;			/* Actual mode used: 1=ratio, 2=amp */
	int sense_mode;			/* enum radar_sense_mode: 0=Detail, 1=Range */
	float doppler_span_hz;		/* Half-span (+-Hz, e.g. 25, 50, 100) */
	float max_vel_ms;		/* Velocity corresponding to +doppler_span_hz */

	int locked_source_id;		/* -1 = Auto */
	int active_source_id;
	char source_label[24];
	float source_fps;
	float source_snr_db;
	float source_rssi_dbfs;

	float motion_score;		/* 0..100 smoothed (active AP in Detail, fused in Range) */
	float motion_raw;		/* Unsmoothed dynamic ratio */
	int state;			/* enum radar_motion_state */
	int monitored_count;		/* Number of spatially diverse APs monitored (1..6) */
	int monitored_active;		/* How many monitored APs are currently >= MICRO */
	char zone_label[40];		/* "QUIET", "SECTOR", "LOCAL (2/4 APs)", etc. */
	float peak_doppler_hz;		/* Signed dominant Doppler Hz */
	float peak_vel_ms;		/* Signed radial velocity m/s */
	float breath_bpm;		/* Estimated breathing rate (5..35 BPM, 0 if none) */
	float breath_conf;		/* 0..1 confidence */
	float breath_wave;		/* Sign-stabilized PC1 respiration displacement (-1..+1) */
	float heart_bpm;		/* Estimated resting heart rate (48..118 BPM, 0 if none) */
	float heart_conf;		/* 0..1 confidence */
	float phase_deg;		/* Mean RX1-RX0 differential phase (-180..+180 deg) */
	float coherence;		/* 0..1 inter-antenna complex coherence */

	float doppler_db[RADAR_DOPPLER_BINS];		/* Signed power spectrum (dB rel peak/floor) */
	float csi_amp[RADAR_SUBCARRIERS];		/* Normalized subcarrier magnitude */
	float csi_phase_deg[RADAR_SUBCARRIERS];		/* Differential phase per subcarrier */
	float motion_hist[RADAR_HIST_LEN];		/* Chronological motion score history */
	int hist_n;

	int n_sources;
	struct radar_source_info sources[RADAR_MAX_SOURCES];
};

/* Live runtime configuration (modifiable via CLI and POST /api/control). */
struct radar_config {
	int band;			/* 0=2.4G, 1=5G, 2=6G */
	int channel;			/* Wi-Fi channel (e.g. 36, 149, 6) */
	double freq_mhz;		/* Derived from (band, channel) */
	int dual_rx;			/* 1=dual-RX coherent (default), 0=single-RX */
	int csi_mode;			/* enum radar_csi_mode */
	int sense_mode;			/* enum radar_sense_mode (0=detail, 1=range) */
	float doppler_span_hz;		/* 10, 25, 50, or 100 Hz (fs_slow = 2*span) */
	float sensitivity;		/* Motion sensitivity multiplier (0.25..4.0, default 1.0) */
	int gain_auto;			/* 1=auto-gain, 0=manual lna/lpf */
	int lna;			/* 0..4 */
	int lpf;			/* 0..9 */
	int target_source_id;		/* -1 = Auto best source, >=0 = pinned source id */
};

/* Pipeline & radio counters. */
struct radar_stats {
	uint64_t slices;
	uint64_t slices_lost;
	uint64_t triggers;
	uint64_t ltf_ok;
	uint64_t mac_decoded;
	uint64_t csi_obs;
	int peak_adc;
	int clip_looks;
	int eff_lna;
	int eff_lpf;
};

/* ---- Wi-Fi channel helpers (radar_csi.c) ------------------------------------------------------ */
int radar_channel_valid(int band, int channel);
double radar_channel_freq_mhz(int band, int channel);
int radar_default_channel(int band);

/* ---- Streaming 40->20 Msps OFDM L-LTF CSI extractor (radar_csi.c) ----------------------------- */
struct radar_csi;
typedef void (*radar_csi_fn)(void *ctx, const struct radar_csi_obs *obs);

struct radar_csi *radar_csi_new(int dual_rx, double fs_in_hz, radar_csi_fn cb, void *ctx);
void radar_csi_free(struct radar_csi *c);
void radar_csi_reset(struct radar_csi *c);
/* Fast strided slice energy probe: returns 1 if slice has RF energy above noise floor (or active). */
int radar_csi_slice_active(struct radar_csi *c, const uint32_t *words, int n_words);
/* Feed one raw 14-bit IQ slice (2048 words = 1024 dual-RX pairs or 2048 single-RX samples). */
void radar_csi_feed_raw14(struct radar_csi *c, const uint32_t *words, int n_words, double slice_t_s);
/* Feed pre-unpacked 20 Msps complex IQ directly (used by replay & synthetic unit tests). */
void radar_csi_feed_cf20(struct radar_csi *c, const radar_cf *x0, const radar_cf *x1, int n, double start_t_s);
void radar_csi_take_stats(struct radar_csi *c, struct radar_stats *out);

/* ---- Micro-Doppler STFT & Motion / Breathing Engine (radar_doppler.c) ------------------------- */
struct radar_doppler;

struct radar_doppler *radar_doppler_new(void);
void radar_doppler_free(struct radar_doppler *d);
void radar_doppler_reset(struct radar_doppler *d);
void radar_doppler_set_config(struct radar_doppler *d, const struct radar_config *cfg);
void radar_doppler_push(struct radar_doppler *d, const struct radar_csi_obs *obs);
void radar_doppler_compute(struct radar_doppler *d, double now_s, struct radar_frame *out);

/* ---- Non-blocking HTTP/1.1 + SSE server (radar_http.c) ---------------------------------------- */
struct radar_http;
typedef int (*radar_status_cb)(void *ctx, char *buf, size_t cap);
typedef int (*radar_control_cb)(void *ctx, const char *body, char *err, size_t err_cap);

struct radar_http *radar_http_new(const char *listen_ip, int port,
				  radar_status_cb on_status, radar_control_cb on_control, void *cb_ctx);
void radar_http_free(struct radar_http *h);
int radar_http_bound_port(const struct radar_http *h);
int radar_http_client_count(const struct radar_http *h);
void radar_http_broadcast_frame(struct radar_http *h, const struct radar_frame *f);
void radar_http_poll_once(struct radar_http *h, int timeout_ms);

/* JSON serialization helpers (radar_http.c). */
int radar_format_frame_json(const struct radar_frame *f, char *buf, size_t cap);

#endif
