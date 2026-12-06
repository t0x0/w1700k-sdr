/* SPDX-License-Identifier: MIT */
/* nRF24 / Enhanced ShockBurst / XN297 2.4 GHz wideband passive sniffer:
 * shared types, RF constants, bounded string builder, and module interfaces. */
#ifndef ESB_H
#define ESB_H

#include <complex.h>
#include <stddef.h>
#include <stdint.h>

#include "gps.h"

typedef float _Complex cf;

/* Stream ring geometry (matches w1700k_sdr driver and sniffer/src/front.h). */
#define ESB_SLICE_SAMPLES 2048
#define ESB_SLICE_BYTES 8192

/* nRF24 2.4 GHz grid: 126 channels at 2400..2525 MHz, 1 MHz spacing (nRF24L01+ PS §6.3). */
#define ESB_NCHAN 126
#define ESB_CH0_HZ 2400000000.0
#define ESB_CH_SPACING_HZ 1000000.0
#define ESB_DEFAULT_FS 160000000.0
#define ESB_DEFAULT_LO_HZ 2462500000.0
#define ESB_DEFAULT_PCAP_PORT 57014
#define ESB_DEFAULT_HTTP_PORT 57015

/* DDC output sample rate: exact 8.0 Msps at 160, 80, and 40 Msps capture rates
 * -> exact integer samples/symbol: 4 (2 Mbps), 8 (1 Mbps), 32 (250 kbps). */
#define ESB_CHAN_FS_HZ 8000000.0

/* Packet limits (nRF24L01+ PS §7.3). */
#define ESB_ADDR_MIN 3
#define ESB_ADDR_MAX 5
#define ESB_PAYLOAD_MAX 32
#define ESB_CRC_MAX 2
#define ESB_BODY_BITS_MAX (ESB_ADDR_MAX * 8 + 9 + ESB_PAYLOAD_MAX * 8 + ESB_CRC_MAX * 8)

/* Rate bitmask flags. */
#define ESB_RATE_MASK_2M   (1u << 0)
#define ESB_RATE_MASK_1M   (1u << 1)
#define ESB_RATE_MASK_250K (1u << 2)
#define ESB_RATE_MASK_ALL  (ESB_RATE_MASK_2M | ESB_RATE_MASK_1M | ESB_RATE_MASK_250K)

/* Gain tracking sentinel (matches SNIFF_GAIN_UNKNOWN / ELRS_GAIN_UNKNOWN). */
#define ESB_GAIN_UNKNOWN (-1.0f)
#define ESB_GAINS 16
#define ESB_FIX_KEEPS_S 2.5

static inline double esb_channel_hz(int ch)
{
	return ESB_CH0_HZ + ESB_CH_SPACING_HZ * (double)ch;
}

/* ---- stream ring view ------------------------------------------------------------------------- */

struct esb_ring_view {
	const uint64_t *completed;
	const uint32_t *ctrl;
	const uint8_t *slices;
	uint32_t n_slices, slots;
	int final;
	int dual_rx;			/* 1 = 2-path interleaved beats (1024 time samples/slice per path) */
};

static inline int esb_ring_slice_samples(const struct esb_ring_view *v)
{
	return (v && v->dual_rx) ? (ESB_SLICE_SAMPLES / 2) : ESB_SLICE_SAMPLES;
}

static inline uint64_t esb_ring_completed(const struct esb_ring_view *v)
{
	return __atomic_load_n(v->completed, __ATOMIC_ACQUIRE);
}

static inline const uint32_t *esb_ring_slice(const struct esb_ring_view *v, uint64_t seq)
{
	uint64_t done = esb_ring_completed(v);
	uint64_t keep = v->n_slices > v->slots + 64 ? (uint64_t)(v->n_slices - v->slots - 64) : 0;

	if (seq >= done || done - seq > keep)
		return NULL;
	if (((v->ctrl[seq % v->n_slices] >> 16) & 0x3fffu) != ESB_SLICE_BYTES)
		return NULL;
	return (const uint32_t *)(const void *)(v->slices + (seq % v->n_slices) * (uint64_t)ESB_SLICE_BYTES);
}

/* ---- overflow-safe bounded string builder (esb_proto.c) --------------------------------------- */

struct esb_sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

void esb_sb_init(struct esb_sb *sb, char *buf, size_t cap);
void esb_sb_puts(struct esb_sb *sb, const char *s);
void esb_sb_printf(struct esb_sb *sb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void esb_sb_put_json_str(struct esb_sb *sb, const char *s);

/* ---- framing, CRC & XN297 (esb_proto.c) ------------------------------------------------------- */

#define XN297_SCRAMBLE_LEN 42
extern const uint8_t xn297_scramble[XN297_SCRAMBLE_LEN];

uint16_t esb_crc(const uint8_t *bits, int nbits, uint16_t poly, uint16_t init, int width);
uint8_t esb_crc8(const uint8_t *bits, int nbits);
uint16_t esb_crc16(const uint8_t *bits, int nbits);
uint8_t esb_bitrev8(uint8_t b);

enum esb_kind {
	ESB_ENHANCED = 0,
	ESB_LEGACY = 1,
	ESB_XN297 = 2,
	ESB_XN297_ENHANCED = 3,
	ESB_EXT9 = 4			/* 9-bit extended header (MSB=1 + seq8) + 31B payload = 257b + CRC16 */
};

struct esb_packet {
	uint8_t addr[ESB_ADDR_MAX];
	int addr_len;
	uint8_t payload[ESB_PAYLOAD_MAX];
	int payload_len;
	int pid, no_ack;
	int crc_len;			/* 1 or 2 */
	uint16_t crc;			/* validated CRC value */
	enum esb_kind kind;
	int bit_offset;			/* bit offset in demodulated burst where address began */
	int ambig_leg32;		/* 1 if single-packet ESB_EXT9 also passed 256b Legacy CRC-16 */
	int repaired;			/* 0 = clean CRC, 1 = Chase-1 repaired, 2 = Chase-2 repaired */
	int preamble_rescued;		/* 1 = decoded via known-address sync despite damaged preamble */
};

#define ESB_KNOWN_MAX 64

struct esb_known_addr {
	uint8_t addr[ESB_ADDR_MAX];
	int addr_len;
	enum esb_kind kind;
	int payload_len;		/* dominant payload length (0..32), or -1 if unknown */
};

struct esb_bit_span {
	int start;
	int end;
};

struct esb_scan_cfg {
	int try_enhanced;		/* ESB with 9-bit PCF (default 1) */
	int try_legacy;			/* Legacy ShockBurst without PCF (default 0) */
	int try_xn297;			/* Real XN297 (0x71 0x0F 0x55 preamble, standard + enhanced) */
	uint16_t xn297_crc_init;	/* default 0xB5D2 */
	uint16_t xn297_crc_xorout;	/* extra final XOR mask for vendor clones (default 0x0000) */
	int crc8;			/* also try 1-byte CRC (default 0) */
	int require_preamble;		/* verify 0xAA/0x55 preamble before ESB address (default 1) */
	int addr_min, addr_max;		/* 3..5 */
};

void esb_scan_cfg_default(struct esb_scan_cfg *cfg);

typedef void (*esb_found_fn)(void *ctx, const struct esb_packet *p);

int esb_scan(const uint8_t *bits, int nbits, const struct esb_scan_cfg *cfg, esb_found_fn cb, void *ctx);
/* Known-address soft-sync rescue (preamble-damaged packet 0 + Chase-1/2 CRC-16 repair).
 * Strictly restricted to confirmed addresses in `known[0..n_known-1]` (zero false devices). */
int esb_scan_known_chase(const uint8_t *bits, const float *llr, int nbits,
			 const struct esb_scan_cfg *cfg,
			 const struct esb_known_addr *known, int n_known,
			 const struct esb_bit_span *skip_spans, int n_skip,
			 int max_chase, esb_found_fn cb, void *ctx);
/* Exposed for unit tests: CRC-16/CCITT syndrome for a 1-bit flip `dist` bits from end of frame. */
uint16_t esb_crc16_syndrome(int dist_from_end);

/* ---- wideband 126-channel burst detector (esb_detect.c) --------------------------------------- */

struct esb_burst {
	int channel;			/* 0..125 */
	int64_t first, last;		/* capture sample indices */
	double lo_hz;			/* LO active when burst was detected (for mid-stream retune/sweep160) */
	float power, floor;		/* linear power & channel floor in ADC^2 units */
	float p0, p1;			/* mean active-look power on path 0 / path 1 (dual-RX) */
	float min_p0, min_p1;		/* minimum active-look power on path 0 / path 1 (dual-RX) */
};

struct esb_detect_cfg {
	double fs, lo_hz;
	float open_db, strong_db;
	double max_us;			/* default 1600 us (covers full 32B 250 kbps packet = 1316 us) */
	int dual_rx;			/* 1 = 2-path interleaved beats (paths 0 & 1 combined in detector) */
	int band_ch_min, band_ch_max;	/* band profile channel window (0,0 = full 0..125) */
	int band_ch_strict;		/* 1 = intersect band window even with explicit chan_mask (sweep160) */
	uint8_t chan_mask[16];		/* 126-bit mask of enabled channels (all 0 = all 0..125) */
};

struct esb_detect;
typedef void (*esb_burst_fn)(void *ctx, const struct esb_burst *b);

struct esb_detect *esb_detect_new(const struct esb_detect_cfg *cfg, esb_burst_fn cb, void *ctx);
void esb_detect_free(struct esb_detect *d);
int esb_detect_stride(const struct esb_detect *d);
void esb_detect_slice(struct esb_detect *d, uint64_t seq, const uint32_t *words);
void esb_detect_reset(struct esb_detect *d);
/* Re-map channel FFT bins & usable channel set after a live LO retune or band-mode switch. */
void esb_detect_set_lo(struct esb_detect *d, double lo_hz, int ch_min, int ch_max, int ch_strict);
/* Restrict burst detection to a subset of channels (126-bit mask); lo==0 && hi==0 scans all usable. */
void esb_detect_set_focus(struct esb_detect *d, uint64_t lo, uint64_t hi);
/* Inform detector of confirmed/tracked channels (126-bit mask) for skirt-bypass & local CFAR. */
void esb_detect_set_tracked(struct esb_detect *d, uint64_t lo, uint64_t hi);
void esb_detect_dc(const struct esb_detect *d, float *i, float *q);
void esb_detect_dc2(const struct esb_detect *d, float *i0, float *q0, float *i1, float *q1);
int esb_detect_take_peak(struct esb_detect *d);
int esb_detect_take_clips(struct esb_detect *d);
int esb_detect_take_oob_clips(struct esb_detect *d);
int esb_detect_take_hots(struct esb_detect *d);
void esb_detect_take_chain_metrics(struct esb_detect *d, int chain, int *peak, int *clips, int *hots);
float esb_detect_floor(const struct esb_detect *d, int ch);
uint64_t esb_detect_images(const struct esb_detect *d);

/* ---- on-demand cascaded half-band DDC (esb_ddc.c) --------------------------------------------- */

struct esb_ddc;

/* Dual-RX path selection mode for esb_ddc_extract_dual() / esb_ddc_extract2_dual(). */
#define ESB_DDC_MRC   0			/* coherent dual-RX MRC combining (paths 0 & 1) */
#define ESB_DDC_PATH0 1			/* single-path extraction of path 0 from dual-RX beats */
#define ESB_DDC_PATH1 2			/* single-path extraction of path 1 from dual-RX beats */
#define ESB_DDC_IRC   3			/* blind 2-RX orthogonal-complement IRC (w_perp) nulling */

#define ESB_FIR20_TAPS   64
#define ESB_FIR20_PHASES 2

/* 2x2 Hermitian sample covariance R = [[r00, r01], [r01*, r11]] for Blind 2-RX IRC. */
struct esb_cov2 {
	double r00, r11;
	double r01_re, r01_im;
	int samples;
};

/* Dominant interference spatial vector u_I and orthogonal nulling weight w_perp = [-u_I1*, u_I0*]. */
struct esb_irc_weights {
	float u0_re, u0_im;
	float u1_re, u1_im;
	float w0_re, w0_im;
	float w1_re, w1_im;
	double lam_max, lam_min;
	int valid;			/* 1 if dominant directional interferer found, 0 if isotropic fallback */
};

/* Summary of a Blind 2-RX IRC combining pass over an 8.0 Msps dual-RX burst. */
struct esb_irc_info {
	double lam_max;			/* dominant per-sample eigenvalue across active interferer blocks */
	double lam_min;			/* orthogonal per-sample eigenvalue across active interferer blocks */
	float peak_res_pwr;		/* peak 64-sample block residual power in y_perp */
	int applied;			/* 1 if at least one directional spatial null was applied */
};

struct esb_ddc *esb_ddc_new(const struct esb_ring_view *v, double fs, double lo_hz);
void esb_ddc_free(struct esb_ddc *d);
void esb_ddc_set_lo(struct esb_ddc *d, double lo_hz);
/* Copy the 64-tap Q15 20->8 Msps (5:2) polyphase fir20 taps for phase 0 or 1. */
int esb_ddc_fir20_taps(const struct esb_ddc *d, int phase, int16_t *out, int max_taps);
/* Solve 2x2 Hermitian covariance R for dominant spatial vector u_I and orthogonal nulling weight
 * w_perp = [-u_I1*, u_I0*] (with optional pre-burst interference covariance and regularized fallback). */
void esb_irc_solve(const struct esb_cov2 *cov, const struct esb_cov2 *pre_cov,
		   struct esb_irc_weights *out);
/* Project dual-RX 8.0 Msps streams (x0, x1) onto y_perp = w_perp^H [x0; x1] into `out` (may alias x0). */
int esb_ddc_irc_combine(struct esb_ddc *d, const cf *x0, const cf *x1, int n,
			const struct esb_cov2 *pre_cov, cf *out, struct esb_irc_info *info);
/* Extract dual-RX channel [first, last] at 8.0 Msps and apply Blind 2-RX w_perp IRC nulling.
 * Reuses cached 20 Msps dual-RX CIC-8 buffers when called immediately after ESB_DDC_MRC. */
int esb_ddc_extract_irc(struct esb_ddc *d, int channel, int64_t first, int64_t last,
			float dc0_i, float dc0_q, float dc1_i, float dc1_q,
			cf *out, int max_out, int64_t *out_start_sample,
			struct esb_irc_info *info);
/* Extract channel [first, last] into `out` at exact 8.0 Msps.
 * When ring view has dual_rx enabled, extracts both paths and applies coherent MRC combining.
 * Returns number of output samples written (<= max_out). */
int esb_ddc_extract(struct esb_ddc *d, int channel, int64_t first, int64_t last, float dc_i, float dc_q,
		    cf *out, int max_out, int64_t *out_start_sample);
int esb_ddc_extract_dual(struct esb_ddc *d, int channel, int64_t first, int64_t last,
			 int rx_mode, float dc0_i, float dc0_q, float dc1_i, float dc1_q,
			 cf *out, int max_out, int64_t *out_start_sample);
/* Extract two overlapping channels at 160 Msps in a single shared pass over the capture ring.
 * Falls back to two sequential extractions when capture rate != 160 Msps. */
void esb_ddc_extract2(struct esb_ddc *d,
		      int ch0, int64_t first0, int64_t last0, cf *out0, int max_out0,
		      int64_t *out_start0, int *n_out0,
		      int ch1, int64_t first1, int64_t last1, cf *out1, int max_out1,
		      int64_t *out_start1, int *n_out1,
		      float dc_i, float dc_q);
void esb_ddc_extract2_dual(struct esb_ddc *d,
			   int ch0, int64_t first0, int64_t last0, int mode0, cf *out0, int max_out0,
			   int64_t *out_start0, int *n_out0,
			   int ch1, int64_t first1, int64_t last1, int mode1, cf *out1, int max_out1,
			   int64_t *out_start1, int *n_out1,
			   float dc0_i, float dc0_q, float dc1_i, float dc1_q);
int esb_ddc_lapped(const struct esb_ddc *d);
int64_t esb_ddc_converted(const struct esb_ddc *d);

/* ---- GFSK demodulator (esb_demod.c) ----------------------------------------------------------- */

/* Demodulate `nsamp` complex baseband samples at `sps` samples/symbol into hard bits.
 * Estimates CFO strictly over the active burst envelope (ignoring leading/trailing noise),
 * returning mean frequency in rad/sample via `mean_freq` and active-burst mean power via `mean_pwr`.
 * For multi-rate scanning of one burst, call `esb_demod_prep` once and `esb_demod_slice` per rate. */
#define ESB_DEMOD_SEGS_MAX 16

struct esb_demod_seg {
	int first, last;
	double mean_freq;
	float mean_pwr;
	float p_thr;
};

int esb_demod_prefilter(const cf *iq, int nsamp, double cfo_rad, int sps, cf *out);
int esb_demod_prep(const cf *iq, int nsamp, float *freq_scratch, float *pwr_scratch,
		   double *mean_freq, float *mean_pwr, float *p_thr_out,
		   int *act_first_out, int *act_last_out);
int esb_demod_segments(const float *freq, const float *pwr, int nf, float noise_floor,
		       struct esb_demod_seg *segs, int max_segs);
int esb_demod_slice_soft(const float *freq, const float *pwr, int nf, int act_first, int act_last,
			 int sps, double mean_freq, float p_thr, uint8_t *bits, float *llr,
			 int max_bits, int *start_sample_out);
int esb_demod_slice(const float *freq, const float *pwr, int nf, int act_first, int act_last,
		    int sps, double mean_freq, float p_thr, uint8_t *bits, int max_bits, int *start_sample_out);
int esb_demod_into(const cf *iq, int nsamp, int sps, float *freq_scratch, float *pwr_scratch,
		   uint8_t *bits, int max_bits, double *mean_freq, float *mean_pwr);

/* Preamble / known-address coherent CFO & modulation-index refinement output. */
struct esb_cfo_ref {
	double cfo_rad;			/* refined carrier offset in rad/sample at 8.0 Msps */
	float h_mod;			/* estimated or nominal modulation index h */
	float score;			/* normalized coherent correlation score in [0, 1] */
	int anchor_sample;		/* sample index of matched preamble/address start (-1 if none) */
	int anchor_is_known;		/* 1 if locked onto a confirmed address, 0 if preamble-only */
};

/* Refine carrier frequency offset (removing DC-imbalance & FM-click bias) and symbol anchor
 * via modulation-stripped coherent correlation against known addresses and/or 0xAA/0x55 preamble. */
int esb_demod_refine_cfo(const cf *iq, int nsamp, int act_first, int act_last, int sps,
			 double init_cfo_rad, const struct esb_known_addr *known, int n_known,
			 struct esb_cfo_ref *out);

/* 4-state GFSK Viterbi MLSE with Per-Survivor Phase+Frequency Processing (PSP) and 2-step SOVA
 * soft LLRs. Uses exact BT=0.5 3-symbol Gaussian phase templates and a 32-bit sliding-window
 * traceback (zero heap allocation, <4 KiB stack). If h_mod <= 0, uses nominal nRF24 h. */
int esb_demod_mlse4(const cf *iq, int nsamp, int act_first, int act_last, int sps,
		    double cfo_rad, float h_mod, int anchor_sample,
		    uint8_t *bits, float *llr, int max_bits, int *start_sample_out);

/* ---- thread-safe per-device tracker (esb_track.c) --------------------------------------------- */

#define ESB_TRACK_MAX 512

struct esb_track_cfg {
	int confirm_crc16;		/* hits before enhanced CRC-16 device confirmed (default 2) */
	int confirm_other;		/* hits before CRC-8 / legacy / XN297 confirmed (default 3) */
	double expire_ms;		/* forget silent devices after this ms (default 30000) */
	int keep_payload;		/* retain last payload (default 1) */
};

struct esb_rx_meta {
	uint64_t t_ns;
	int channel;
	int rate_bps;
	float rssi_dbfs;
	float noise_dbfs;
	float rssi_dbm;
	float noise_dbm;
	int have_dbm;
	float cfo_hz;
	int has_fix;
	struct gps_fix fix;
};

struct esb_tracker;

void esb_track_cfg_default(struct esb_track_cfg *cfg);
struct esb_tracker *esb_track_new(const struct esb_track_cfg *cfg);
void esb_track_free(struct esb_tracker *t);
void esb_track_set_keep_payload(struct esb_tracker *t, int keep);
void esb_track_clear(struct esb_tracker *t);
/* Fold in one validated packet. Returns 1 if device just became confirmed, 2 if already confirmed, 0 if unconfirmed. */
int esb_track_add(struct esb_tracker *t, const struct esb_packet *p, const struct esb_rx_meta *m);
int esb_track_prefers_legacy(struct esb_tracker *t, const uint8_t *addr, int addr_len, int rate_bps);
int esb_track_snapshot_known(struct esb_tracker *t, int rate_bps,
			     struct esb_known_addr *out, int max_out);
void esb_track_expire(struct esb_tracker *t, uint64_t now_ns);
void esb_track_counts(struct esb_tracker *t, int *total_devs, int *confirmed_devs);
int esb_track_json(struct esb_tracker *t, char *buf, size_t cap, uint64_t now_ns);
/* Format a single validated packet/device SSE event JSON into buf; returns length written. */
int esb_packet_json(const struct esb_packet *p, const struct esb_rx_meta *m, int confirmed,
		    int include_payload, char *buf, size_t cap);

/* ---- classic PCAP DLT_USER0 writer (esb_capture.c) -------------------------------------------- */

#define ESB_DLT_USER0 147
#define ESB_PCAP_MAGIC 0xa1b2c3d4u
#define ESB_PCAP_VERSION 1
#define ESB_PCAP_HDR_LEN 18
#define ESB_CAP_PREAMBLE_LEN 24
#define ESB_CAP_RECORD_MAX (16 + ESB_PCAP_HDR_LEN + ESB_PAYLOAD_MAX)

enum esb_rate_code { ESB_RATE_250K = 0, ESB_RATE_1M = 1, ESB_RATE_2M = 2 };

size_t esb_cap_preamble(uint8_t *out);
size_t esb_cap_record(uint8_t *out, const struct esb_packet *p, const struct esb_rx_meta *m, int include_payload);

/* ---- pipeline (esb_pipe.c) -------------------------------------------------------------------- */

struct esb_pipe_cfg {
	double fs, lo_hz;
	int workers;
	int pump_cpu;			/* >= 0: exclude this core from detector/workers so pump thread never stalls them */
	int dual_rx;			/* 1 = coherent 2-path MRC (default live); 0 = single-path */
	int follow;			/* 1 = lock to active/hopping ESB channels + periodic/chase discovery */
	unsigned int rate_mask;		/* ESB_RATE_MASK_* */
	struct esb_scan_cfg scan;
	struct esb_track_cfg track;
	int include_payload;		/* emit payloads in PCAP, SSE, and tracker JSON (default 1; --no-payloads to strip) */
	int have_cal;
	float cal_db;
	int have_noise;
	float noise_dbm;
	float open_db, strong_db;
	double max_burst_us;
	double drop_s;
	int verbose;
	int band_ch_min, band_ch_max;
	int band_ch_strict;
	uint8_t chan_mask[16];
};

struct esb_pipe_stats {
	uint64_t slices, slices_lost;
	uint64_t bursts, bursts_dropped, bursts_lapped, images;
	uint64_t packets, packets_confirmed, duplicates;
	uint64_t chase1_repaired, chase2_repaired, preamble_rescued;
	uint64_t converted, located, clock_sets;
	int devices_total, devices_confirmed, queued;
	int tracking, tracked_channels;
	uint64_t ddc_fast, ddc_mrc, ddc_batched;
	uint64_t irc_attempts, irc_recovered;
	uint64_t mlse_attempts, mlse_recovered;
	float floor_dbfs[ESB_NCHAN];
	uint64_t ch_bursts[ESB_NCHAN];
	uint64_t ch_dropped[ESB_NCHAN];
	uint64_t ch_packets[ESB_NCHAN];
};

struct esb_pipe;
typedef void (*esb_pcap_fn)(void *ctx, const uint8_t *rec, size_t len);
typedef void (*esb_event_fn)(void *ctx, const char *json, size_t len);

struct esb_pipe *esb_pipe_new(const struct esb_pipe_cfg *cfg, const struct esb_ring_view *view,
			      esb_pcap_fn on_pcap, esb_event_fn on_event, void *ctx);
void esb_pipe_free(struct esb_pipe *p);
int esb_pipe_start(struct esb_pipe *p, uint64_t from_seq, uint64_t epoch_ns);
void esb_pipe_stop(struct esb_pipe *p);
void esb_pipe_drain(struct esb_pipe *p, uint64_t upto_seq);
void esb_pipe_stats(struct esb_pipe *p, struct esb_pipe_stats *out);
int esb_pipe_take_peak(struct esb_pipe *p);
int esb_pipe_take_clips(struct esb_pipe *p);
int esb_pipe_take_oob_clips(struct esb_pipe *p);
int esb_pipe_take_hots(struct esb_pipe *p);
void esb_pipe_take_chain_metrics(struct esb_pipe *p, int chain, int *peak, int *clips, int *hots);
void esb_pipe_follow_state(struct esb_pipe *p, int *tracking, uint64_t *lo, uint64_t *hi);
void esb_pipe_set_lo(struct esb_pipe *p, double lo_hz, int ch_min, int ch_max, int ch_strict, uint64_t after_seq);
int esb_pipe_fix(struct esb_pipe *p, int64_t at, const struct gps_fix *fix);
int64_t esb_pipe_newest(struct esb_pipe *p);
void esb_pipe_gain(struct esb_pipe *p, int64_t at, float less_db);
uint64_t esb_pipe_time_ns(struct esb_pipe *p, int64_t sample);
int esb_pipe_devices_json(struct esb_pipe *p, char *dst, size_t cap);
void esb_pipe_clear_devices(struct esb_pipe *p);
void esb_pipe_set_flags(struct esb_pipe *p, int include_payload, int try_xn297, int try_legacy, int crc8);
void esb_pipe_set_emit_events(struct esb_pipe *p, int enable);
/* Pure scheduling helper: returns 1 if an unproductive burst should be dropped under load. */
int esb_pipe_unprod_drop(int dead_ch, int active_nb, int q_tot, uint64_t cb, unsigned int *mask_out);

/* ---- HTTP/1.1 + SSE server (esb_http.c) ------------------------------------------------------- */

struct esb_http_stats {
	int listening;
	int sse_clients;
	uint64_t requests;
	uint64_t sse_accepted, sse_dropped, bytes_sent;
};

typedef int (*esb_json_fn)(void *ctx, char *buf, size_t cap);
typedef int (*esb_control_fn)(void *ctx, const char *method, const char *body, char *resp, size_t resp_cap);

struct esb_http;

struct esb_http *esb_http_new(const char *address, int port, size_t ring_bytes,
			      esb_json_fn on_status, esb_json_fn on_devices,
			      esb_control_fn on_control, void *ctx);
int esb_http_start(struct esb_http *h);
void esb_http_stop(struct esb_http *h, int flush_ms);
void esb_http_emit(struct esb_http *h, const char *json, size_t len);
int esb_http_has_clients(const struct esb_http *h);
void esb_http_stats(struct esb_http *h, struct esb_http_stats *out);
int esb_http_port(struct esb_http *h);

/* ---- Band mode, OOB-safe adaptive 320->160 MHz filter & sweep160 scheduler (esb_band.c) ------- */

enum esb_band_mode {
	ESB_BAND_WIDE = 0,		/* default: LO=2462.5 MHz, RF_FILTER=320 MHz (full 126-ch 2400..2525 MHz + OOB) */
	ESB_BAND_ISM = 1,		/* LO=2442.5 MHz, RF_FILTER=160 MHz (ISM ch 0..83, +-41 MHz) */
	ESB_BAND_OOB = 2,		/* LO=2505.0 MHz, RF_FILTER=80 MHz (above-ISM ch 84..125, Wi-Fi/BLE in stopband) */
	ESB_BAND_SWEEP160 = 3,		/* 2-dwell RF_FILTER=160 MHz sweep: Dwell A 2425 MHz / Dwell B 2495 MHz */
};

enum esb_filter_reason {
	ESB_FILTER_STATIC = 0,		/* user/mode fixed filter (or unclipped 320 MHz wide) */
	ESB_FILTER_CLIP = 1,		/* clip-triggered OOB adaptive 320->160 MHz */
	ESB_FILTER_FOLLOW = 2,		/* --follow in-band adaptive 320->160 MHz (max |f_ch - LO| <= 40 MHz) */
	ESB_FILTER_SWEEP160 = 3,	/* sweep160 2-dwell 160 MHz filtered sweep */
};

#define ESB_LO_WIDE_HZ     2462500000.0
#define ESB_LO_ISM_HZ      2442500000.0
#define ESB_LO_OOB_HZ      2505000000.0
#define ESB_LO_SWEEP_A_HZ  2425000000.0	/* <1.0 dB flat across 2380..2470 MHz (ch 0..70) */
#define ESB_LO_SWEEP_B_HZ  2495000000.0	/* <1.0 dB flat across 2450..2540 MHz (ch 50..125) */
#define ESB_SWEEP_A_CH_MIN 0
#define ESB_SWEEP_A_CH_MAX 70
#define ESB_SWEEP_B_CH_MIN 50
#define ESB_SWEEP_B_CH_MAX 125
#define ESB_ISM_CH_MIN     0
#define ESB_ISM_CH_MAX     83
#define ESB_OOB_CH_MIN     84
#define ESB_OOB_CH_MAX     125

#define ESB_FOLLOW_NARROW_MAX_OFF_HZ 40000000.0
#define ESB_SWEEP_DWELL_DEFAULT_MS   350
#define ESB_SWEEP_DWELL_MIN_MS       100
#define ESB_SWEEP_DWELL_MAX_MS       2000

#define ESB_ADAPT_CLIP_LEVEL         7800
#define ESB_ADAPT_CLIP_LOOKS_STEP    1000
#define ESB_ADAPT_CLIP_LOOKS_UP      20
#define ESB_ADAPT_HOT_LOOKS_UP       400
#define ESB_ADAPT_RECOVER_MIN_MS     8000
#define ESB_ADAPT_RECOVER_MAX_MS     60000
#define ESB_ADAPT_FLAP_WINDOW_MS     5000
#define ESB_ADAPT_CLEAN_RESET_MS     15000

struct esb_band_profile {
	enum esb_band_mode mode;
	double lo_hz;
	int filter_mhz;
	int ch_min, ch_max;
	int ch_strict;
};

struct esb_band_ctrl {
	enum esb_band_mode mode;
	int base_filter_mhz;
	double base_lo_hz;
	int adaptive_enabled;
	int sweep_dwell_ms;

	int active_filter_mhz;
	double active_lo_hz;
	int active_ch_min, active_ch_max;
	int active_ch_strict;
	enum esb_filter_reason filter_reason;

	int clip_narrowed;
	int clip_quiet_ms;
	int recover_hold_ms;
	int wide_clean_ms;
	int reverted_recently_ms;
	uint64_t clip_steps;
	uint64_t follow_steps;
	uint64_t sweep_steps;

	int follow_narrowed;

	int sweep_dwell;		/* 0 = Dwell A (2425 MHz), 1 = Dwell B (2495 MHz), -1 = not sweep */
	int sweep_elapsed_ms;
};

struct esb_band_sample {
	int dt_ms;
	int clip_window_ms;		/* > 0 on 1-second clip evaluation windows, 0 on fast ticks */
	int peak;
	int clips;
	int oob_clips;
	int hots;
	int rung;
	int follow_tracking;
	uint64_t follow_lo, follow_hi;
};

struct esb_band_action {
	int set_filter;
	int filter_mhz;
	int set_lo;
	double lo_hz;
	int ch_min, ch_max;
	int ch_strict;
	int hold_gain;			/* 1 -> adaptive 320->160 just fired; hold LNA rung for 1 window */
};

int esb_band_mode_parse(const char *s, enum esb_band_mode *out);
const char *esb_band_mode_name(enum esb_band_mode m);
const char *esb_filter_reason_name(enum esb_filter_reason r);
void esb_band_profile_for(enum esb_band_mode m, int dwell, struct esb_band_profile *out);
double esb_mask_max_offset_hz(uint64_t lo, uint64_t hi, double lo_hz);
int esb_mask_fits_range(uint64_t lo, uint64_t hi, int ch_min, int ch_max);
void esb_band_ctrl_init(struct esb_band_ctrl *c, enum esb_band_mode mode, double lo_hz,
			int filter_mhz, int adaptive_enabled, int sweep_dwell_ms);
void esb_band_ctrl_set_mode(struct esb_band_ctrl *c, enum esb_band_mode mode,
			    int filter_mhz_override, struct esb_band_action *act);
void esb_band_ctrl_set_filter(struct esb_band_ctrl *c, int filter_mhz, struct esb_band_action *act);
void esb_band_ctrl_set_adaptive(struct esb_band_ctrl *c, int enabled, struct esb_band_action *act);
void esb_band_ctrl_step(struct esb_band_ctrl *c, const struct esb_band_sample *s,
			struct esb_band_action *act);

/* ---- 10 Hz LPF-first per-chain auto-gain controller (esb_band.c) ------------------------------ */

#define ESB_GAIN_CHAINS          2
#define ESB_GAIN_RUNGS           10
#define ESB_GAIN_TICK_MS         100
#define ESB_GAIN_CLIP_LEVEL      7800
#define ESB_GAIN_CLIP_100MS      80	/* >= ~4-8% clipping in 100 ms -> step down 1 rung */
#define ESB_GAIN_CLIP_FAST_100MS 400	/* >= ~20-40% hard rail saturation -> step down 2 rungs */
#define ESB_GAIN_CLIP_UP_100MS   2	/* < ~0.1-0.2% clipping -> quiet */
#define ESB_GAIN_HOT_UP_100MS    40	/* < ~2-4% hot looks (>= 3800) -> quiet */
#define ESB_GAIN_RELEASE_MIN_MS  2000	/* smooth release after 2.0 s quiet */
#define ESB_GAIN_RELEASE_MAX_MS  8000	/* anti-flap release backoff ceiling */
#define ESB_GAIN_FLAP_WIN_MS     3000	/* re-clip within 3 s of release doubles hold */
#define ESB_GAIN_CLEAN_RESET_MS  10000

struct esb_gain_rung {
	int lna;
	int lpf;
	float less_db;
};

struct esb_gain_chain_state {
	int rung;
	int quiet_ms;
	int release_hold_ms;
	int clean_ms;
	int raised_recently_ms;
};

struct esb_gain_ctrl {
	int n_chains;			/* 1 = global single/shared gain, 2 = independent per-chain */
	int hold_ms;			/* temporary hold (e.g. after 320->160 MHz filter switch) */
	struct esb_gain_chain_state ch[ESB_GAIN_CHAINS];
	uint64_t steps;
};

struct esb_gain_sample {
	int dt_ms;
	int peak[ESB_GAIN_CHAINS];
	int clips[ESB_GAIN_CHAINS];
	int hots[ESB_GAIN_CHAINS];
	int hold;			/* 1 -> suppress down-step this tick */
};

struct esb_gain_action {
	int changed[ESB_GAIN_CHAINS];
	int any_changed;
	int rung[ESB_GAIN_CHAINS];
	int lna[ESB_GAIN_CHAINS];
	int lpf[ESB_GAIN_CHAINS];
	float less_db[ESB_GAIN_CHAINS];
	float eff_less_db;
};

struct esb_gain_rung esb_gain_ladder_rung(int rung);
float esb_gain_fixed_less_db(int lna, int lpf);
float esb_gain_effective_less_db(int n_chains, const float less_db[ESB_GAIN_CHAINS]);
void esb_gain_ctrl_init(struct esb_gain_ctrl *g, int n_chains);
void esb_gain_ctrl_reset(struct esb_gain_ctrl *g);
void esb_gain_ctrl_set_chains(struct esb_gain_ctrl *g, int n_chains);
void esb_gain_ctrl_hold(struct esb_gain_ctrl *g, int ms);
int esb_gain_ctrl_max_rung(const struct esb_gain_ctrl *g);
void esb_gain_ctrl_step(struct esb_gain_ctrl *g, const struct esb_gain_sample *s,
			struct esb_gain_action *act);

/* Embedded SPA (generated by esb/build.py from esb/web/index.html). */
extern const unsigned char esb_web_index_html[];
extern const size_t esb_web_index_html_len;

#endif
