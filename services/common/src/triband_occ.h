/* SPDX-License-Identifier: MIT */
/* Read-only userspace reader and JSON serializer for MT7996 tri-band background
 * DSP occupancy at MT7996_PROBE_TRIBAND_BASE (0x0090f100).
 *
 * Uses W1700K_SDR_CTL with count=0 (zero writes, zero stream ownership, zero
 * interference with ICAP0 streaming, CTL_BASE, or warm-radio handoff).
 */
#ifndef W1700K_TRIBAND_OCC_H
#define W1700K_TRIBAND_OCC_H

#include <stddef.h>
#include <stdint.h>

#define TRIBAND_OCC_BANDS      3u
#define TRIBAND_OCC_BINS       64u
#define TRIBAND_OCC_HDR_WORDS  12u
#define TRIBAND_OCC_BAND_WORDS 24u
#define TRIBAND_OCC_MAX_RETRY  4u
#define TRIBAND_OCC_STALE_MS   3000u

struct triband_occ_band {
	uint32_t band;		/* 0=2.4 GHz, 1=5 GHz, 2=6 GHz */
	uint32_t seq;		/* even seqlock counter */
	uint32_t flags;		/* MT7996_PROBE_TRIBAND_BF_* */
	uint32_t lo_mhz;	/* center LO frequency in MHz */
	uint32_t bw_mhz;	/* bandwidth in MHz */
	uint32_t snapshots;	/* total snapshots on this band */
	uint32_t ticks_ms;	/* WM monotonic ms at last publish */
	uint8_t  valid;		/* 1 if band has valid occupancy data */
	uint8_t  active;	/* 1 if band capture path is configured */
	uint8_t  streaming;	/* 1 if active ICAP0 streaming band */
	uint8_t  window_snap;	/* 1 if last snapshot came from window capture */
	uint8_t  stale;		/* 1 if firmware or host considers band stale */
	uint8_t  fresh;		/* 1 if valid && !stale */
	uint8_t  learned;	/* 1 if DSP noise shape learned */
	uint8_t  timeout;	/* 1 if last window snapshot timed out */
	uint8_t  dsp_core;	/* DSP core 0..2 */
	uint8_t  icap_src;	/* 0=pool/ICAP0, 1=win/ICAP1, 2=win/ICAP2, 3=win/ICAP0 */
	float    noise_floor_db;/* dBFS [-128.0, 0.0] */
	float    peak_db;	/* dBFS [-128.0, 0.0] */
	float    busy_pct;	/* 0.0 .. 100.0 */
	float    strong_pct;	/* 0.0 .. 100.0 */
	uint8_t  bins_raw[TRIBAND_OCC_BINS]; /* raw 0.5 dB steps from -128.0 dBFS */
	float    bins_db[TRIBAND_OCC_BINS];  /* decoded dBFS [-128.0, -0.5] */
};

struct triband_occ_snapshot {
	int      available;	/* 1 if magic/version matched */
	uint32_t version;
	uint32_t enable;
	uint32_t state;		/* MT7996_PROBE_TRIBAND_ST_* */
	int32_t  active_band;	/* 0..2, or -1 if none */
	uint32_t dsp_mask;	/* bits 0..2 */
	uint32_t period_ms;
	uint32_t cycles;
	uint32_t updates;
	uint32_t errors;
	uint64_t read_mono_ms;	/* host CLOCK_MONOTONIC ms when read */
	struct triband_occ_band bands[TRIBAND_OCC_BANDS];
};

struct triband_occ_tracker {
	uint32_t last_seq[TRIBAND_OCC_BANDS];
	uint64_t last_change_ms[TRIBAND_OCC_BANDS];
	int      seen[TRIBAND_OCC_BANDS];
};

/* Parse raw patch-SRAM words into `out` with seqlock consistency verification,
 * strict range clamping, and optional host-side freshness tracking.
 * Returns 0 on valid magic/version, -1 otherwise (with out->available = 0).
 */
int triband_occ_parse_words(const uint32_t hdr_words[TRIBAND_OCC_HDR_WORDS],
			    const uint32_t band_words[TRIBAND_OCC_BANDS][TRIBAND_OCC_BAND_WORDS],
			    const uint32_t band_seq_after[TRIBAND_OCC_BANDS],
			    uint64_t now_mono_ms,
			    struct triband_occ_tracker *tracker,
			    struct triband_occ_snapshot *out);

/* Read-only poll from `/dev/w1700k-sdr` (or W1700K_TRIBAND_DEV override; regular
 * 336-byte little-endian binary files are accepted for offline/unit testing).
 * Never acquires stream ownership or writes to the device.
 */
int triband_occ_read_device(const char *dev_path,
			    struct triband_occ_tracker *tracker,
			    struct triband_occ_snapshot *out);

/* Serialize `snap` as a compact JSON object into `buf` (NUL-terminated).
 * `bins_out` = 16 (4:1 peak-hold downsampled) or 64 (full resolution).
 * Returns number of bytes written (excluding NUL).
 */
size_t triband_occ_format_json(const struct triband_occ_snapshot *snap,
			       unsigned int bins_out,
			       char *buf, size_t cap);

#endif /* W1700K_TRIBAND_OCC_H */
