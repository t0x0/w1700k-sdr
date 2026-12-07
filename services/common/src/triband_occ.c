// SPDX-License-Identifier: MIT
/* Read-only userspace reader and JSON formatter for MT7996 tri-band background
 * DSP occupancy (MT7996_PROBE_TRIBAND_BASE, 0x0090f100).
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "hw/mt7996/probe_page.h"
#include "uapi/w1700k_sdr.h"
#include "triband_occ.h"

#define TB_CTL_TIMEOUT_MS	250u
#define TB_DEFAULT_DEV		"/dev/w1700k-sdr"

_Static_assert(TRIBAND_OCC_BANDS == MT7996_PROBE_TRIBAND_BANDS, "band count");
_Static_assert(TRIBAND_OCC_BINS == MT7996_PROBE_TRIBAND_BINS, "bin count");
_Static_assert(TRIBAND_OCC_HDR_WORDS == MT7996_PROBE_TRIBAND_HDR_WORDS, "hdr words");
_Static_assert(TRIBAND_OCC_BAND_WORDS == MT7996_PROBE_TRIBAND_BAND_WORDS, "band words");

static uint64_t tb_mono_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0u;
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static float clampf_range(float v, float lo, float hi)
{
	if (!isfinite(v))
		return lo;
	if (v < lo)
		return lo;
	if (v > hi)
		return hi;
	return v;
}

static uint32_t le32_load(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static const char *band_id_str(uint32_t b)
{
	switch (b) {
	case 0u: return "2g4";
	case 1u: return "5g";
	case 2u: return "6g";
	default: return "unknown";
	}
}

static const char *band_name_str(uint32_t b)
{
	switch (b) {
	case 0u: return "2.4 GHz";
	case 1u: return "5 GHz";
	case 2u: return "6 GHz";
	default: return "Unknown";
	}
}

static const char *state_str(uint32_t st)
{
	switch (st) {
	case MT7996_PROBE_TRIBAND_ST_OFF:     return "off";
	case MT7996_PROBE_TRIBAND_ST_RUNNING: return "running";
	case MT7996_PROBE_TRIBAND_ST_PAUSED:  return "paused";
	case MT7996_PROBE_TRIBAND_ST_NO_DSP:  return "no_dsp";
	default:                              return "unknown";
	}
}

static void init_empty_snap(struct triband_occ_snapshot *out, uint64_t now_ms)
{
	memset(out, 0, sizeof(*out));
	out->active_band = -1;
	out->read_mono_ms = now_ms;
	for (uint32_t b = 0u; b < TRIBAND_OCC_BANDS; b++) {
		out->bands[b].band = b;
		out->bands[b].noise_floor_db = -128.0f;
		out->bands[b].peak_db = -128.0f;
		for (uint32_t k = 0u; k < TRIBAND_OCC_BINS; k++)
			out->bands[b].bins_db[k] = -128.0f;
	}
}

int triband_occ_parse_words(const uint32_t hdr_words[TRIBAND_OCC_HDR_WORDS],
			    const uint32_t band_words[TRIBAND_OCC_BANDS][TRIBAND_OCC_BAND_WORDS],
			    const uint32_t band_seq_after[TRIBAND_OCC_BANDS],
			    uint64_t now_mono_ms,
			    struct triband_occ_tracker *tracker,
			    struct triband_occ_snapshot *out)
{
	uint32_t stale_limit;

	if (!out)
		return -1;
	init_empty_snap(out, now_mono_ms);
	if (!hdr_words || !band_words)
		return -1;
	if (hdr_words[0] != MT7996_PROBE_TRIBAND_MAGIC_VAL ||
	    hdr_words[1] != MT7996_PROBE_TRIBAND_VER_VAL)
		return -1;

	out->available = 1;
	out->version = hdr_words[1];
	out->enable = hdr_words[2];
	out->state = hdr_words[3];
	out->active_band = (hdr_words[4] < TRIBAND_OCC_BANDS) ? (int32_t)hdr_words[4] : -1;
	out->dsp_mask = hdr_words[5] & 0x7u;
	out->period_ms = hdr_words[6];
	out->cycles = hdr_words[9];
	out->updates = hdr_words[10];
	out->errors = hdr_words[11];

	stale_limit = out->period_ms ? (out->period_ms * 8u) : TRIBAND_OCC_STALE_MS;
	if (stale_limit < TRIBAND_OCC_STALE_MS)
		stale_limit = TRIBAND_OCC_STALE_MS;
	if (stale_limit > 30000u)
		stale_limit = 30000u;

	for (uint32_t b = 0u; b < TRIBAND_OCC_BANDS; b++) {
		struct triband_occ_band *dst = &out->bands[b];
		const uint32_t *w = band_words[b];
		uint32_t seq0 = w[0];
		uint32_t seq1 = band_seq_after ? band_seq_after[b] : seq0;
		uint32_t flags = w[1];
		uint32_t lo_mhz = w[2];
		uint32_t bw_mhz = w[3];
		int16_t nf_x10 = (int16_t)(w[4] & 0xffffu);
		int16_t pk_x10 = (int16_t)((w[4] >> 16) & 0xffffu);
		uint16_t busy_x10 = (uint16_t)(w[5] & 0xffffu);
		uint16_t strong_x10 = (uint16_t)((w[5] >> 16) & 0xffffu);

		dst->band = b;
		dst->flags = flags;
		dst->active = (flags & MT7996_PROBE_TRIBAND_BF_ACTIVE) ? 1u : 0u;
		dst->streaming = (flags & MT7996_PROBE_TRIBAND_BF_STREAMING) ? 1u : 0u;
		dst->window_snap = (flags & MT7996_PROBE_TRIBAND_BF_WINDOW) ? 1u : 0u;
		dst->learned = (flags & MT7996_PROBE_TRIBAND_BF_LEARNED) ? 1u : 0u;
		dst->timeout = (flags & MT7996_PROBE_TRIBAND_BF_TIMEOUT) ? 1u : 0u;
		dst->dsp_core = (uint8_t)HW_GET(MT7996_PROBE_TRIBAND_BF_DSP_CORE, flags);
		dst->icap_src = (uint8_t)HW_GET(MT7996_PROBE_TRIBAND_BF_ICAP_SRC, flags);
		if (dst->dsp_core >= TRIBAND_OCC_BANDS)
			dst->dsp_core = (uint8_t)b;

		/* Reject torn read (odd seqlock or seq changed mid-copy). */
		if ((seq0 & 1u) != 0u || seq0 != seq1) {
			dst->valid = 0u;
			dst->stale = 1u;
			dst->fresh = 0u;
			continue;
		}

		dst->seq = seq0;
		dst->lo_mhz = lo_mhz <= 10000u ? lo_mhz : 0u;
		dst->bw_mhz = bw_mhz <= 640u ? bw_mhz : 0u;
		dst->snapshots = w[6];
		dst->ticks_ms = w[7];
		dst->valid = ((flags & MT7996_PROBE_TRIBAND_BF_VALID) != 0u && seq0 != 0u) ? 1u : 0u;

		dst->noise_floor_db = clampf_range((float)nf_x10 * 0.1f, -128.0f, 0.0f);
		dst->peak_db = clampf_range((float)pk_x10 * 0.1f, -128.0f, 0.0f);
		if (dst->peak_db < dst->noise_floor_db)
			dst->peak_db = dst->noise_floor_db;
		dst->busy_pct = clampf_range((float)busy_x10 * 0.1f, 0.0f, 100.0f);
		dst->strong_pct = clampf_range((float)strong_x10 * 0.1f, 0.0f, 100.0f);

		for (uint32_t wi = 0u; wi < MT7996_PROBE_TRIBAND_BIN_WORDS; wi++) {
			uint32_t packed = w[8u + wi];

			for (uint32_t j = 0u; j < 4u; j++) {
				uint8_t raw = (uint8_t)((packed >> (8u * j)) & 0xffu);
				uint32_t idx = wi * 4u + j;

				dst->bins_raw[idx] = raw;
				dst->bins_db[idx] = clampf_range((float)raw * 0.5f - 128.0f, -128.0f, 0.0f);
			}
		}

		dst->stale = (flags & MT7996_PROBE_TRIBAND_BF_STALE) ? 1u : 0u;
		if (tracker && dst->valid) {
			if (!tracker->seen[b] || tracker->last_seq[b] != seq0) {
				tracker->seen[b] = 1;
				tracker->last_seq[b] = seq0;
				tracker->last_change_ms[b] = now_mono_ms;
			} else if (now_mono_ms > tracker->last_change_ms[b] &&
				   (now_mono_ms - tracker->last_change_ms[b]) > (uint64_t)stale_limit) {
				dst->stale = 1u;
			}
		}
		dst->fresh = (dst->valid && !dst->stale) ? 1u : 0u;
	}
	return 0;
}

static int ctl_read_words(int fd, uint32_t addr, uint32_t *out, uint32_t count)
{
	for (uint32_t off = 0u; off < count; off += W1700K_SDR_CTL_MAX) {
		struct w1700k_sdr_ctl c;
		uint32_t n = (count - off < W1700K_SDR_CTL_MAX) ? (count - off) : W1700K_SDR_CTL_MAX;

		memset(&c, 0, sizeof(c));
		c.count = 0u;
		c.read_address = addr + 4u * off;
		c.read_count = n;
		c.timeout_ms = TB_CTL_TIMEOUT_MS;
		if (ioctl(fd, W1700K_SDR_CTL, &c) < 0)
			return -errno;
		if (c.result != 0)
			return c.result < 0 ? c.result : -EIO;
		memcpy(out + off, c.read, n * sizeof(uint32_t));
	}
	return 0;
}

static int read_regular_file(int fd, uint32_t *words, uint32_t n_words)
{
	uint8_t buf[MT7996_PROBE_TRIBAND_TOTAL_WORDS * 4u];
	size_t need = (size_t)n_words * 4u;
	size_t got = 0u;

	if (need > sizeof(buf))
		return -EINVAL;
	if (lseek(fd, 0, SEEK_SET) < 0)
		return -errno;
	while (got < need) {
		ssize_t r = read(fd, buf + got, need - got);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (r == 0)
			return -ENODATA;
		got += (size_t)r;
	}
	for (uint32_t i = 0u; i < n_words; i++)
		words[i] = le32_load(buf + 4u * i);
	return 0;
}

int triband_occ_read_device(const char *dev_path,
			    struct triband_occ_tracker *tracker,
			    struct triband_occ_snapshot *out)
{
	uint64_t now_ms = tb_mono_ms();
	const char *env_dev;
	const char *path;
	struct stat st;
	int fd;
	uint32_t hdr[TRIBAND_OCC_HDR_WORDS];
	uint32_t bands[TRIBAND_OCC_BANDS][TRIBAND_OCC_BAND_WORDS];
	uint32_t seq_after[TRIBAND_OCC_BANDS];

	if (!out)
		return -1;
	init_empty_snap(out, now_ms);

	env_dev = getenv("W1700K_TRIBAND_DEV");
	if (env_dev && env_dev[0] && (!dev_path || !dev_path[0] || strcmp(dev_path, TB_DEFAULT_DEV) == 0))
		path = env_dev;
	else
		path = (dev_path && dev_path[0]) ? dev_path : TB_DEFAULT_DEV;

	fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return -1;

	if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
		uint32_t raw[MT7996_PROBE_TRIBAND_TOTAL_WORDS];
		int rc = read_regular_file(fd, raw, MT7996_PROBE_TRIBAND_TOTAL_WORDS);

		close(fd);
		if (rc < 0)
			return -1;
		memcpy(hdr, raw, sizeof(hdr));
		for (uint32_t b = 0u; b < TRIBAND_OCC_BANDS; b++) {
			memcpy(bands[b],
			       raw + TRIBAND_OCC_HDR_WORDS + b * TRIBAND_OCC_BAND_WORDS,
			       sizeof(bands[b]));
			seq_after[b] = bands[b][0];
		}
		return triband_occ_parse_words(hdr, bands, seq_after, now_ms, tracker, out);
	}

	/* Character device path: read-only W1700K_SDR_CTL (count=0). */
	if (ctl_read_words(fd, MT7996_PROBE_TRIBAND_BASE, hdr, TRIBAND_OCC_HDR_WORDS) < 0) {
		close(fd);
		return -1;
	}
	if (hdr[0] != MT7996_PROBE_TRIBAND_MAGIC_VAL || hdr[1] != MT7996_PROBE_TRIBAND_VER_VAL) {
		close(fd);
		return -1;
	}

	/* Read each band slot with bounded seqlock retry to eliminate torn reads. */
	for (uint32_t b = 0u; b < TRIBAND_OCC_BANDS; b++) {
		uint32_t base = MT7996_PROBE_TRIBAND_BAND_BASE(b);
		int ok = 0;

		memset(bands[b], 0, sizeof(bands[b]));
		seq_after[b] = 1u; /* odd -> treated as torn unless verified */
		for (unsigned int attempt = 0u; attempt < TRIBAND_OCC_MAX_RETRY; attempt++) {
			uint32_t s_end = 1u;

			if (ctl_read_words(fd, base, bands[b], TRIBAND_OCC_BAND_WORDS) < 0)
				break;
			if ((bands[b][0] & 1u) != 0u)
				continue;
			if (ctl_read_words(fd, base + MT7996_PROBE_TRIBAND_B_SEQ, &s_end, 1u) < 0)
				break;
			if (s_end == bands[b][0]) {
				seq_after[b] = s_end;
				ok = 1;
				break;
			}
		}
		if (!ok)
			seq_after[b] = bands[b][0] | 1u;
	}

	close(fd);
	return triband_occ_parse_words(hdr, bands, seq_after, now_ms, tracker, out);
}

static size_t json_appendf(char *buf, size_t cap, size_t pos, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (!buf || cap == 0u || pos >= cap - 1u)
		return pos;
	va_start(ap, fmt);
	n = vsnprintf(buf + pos, cap - pos, fmt, ap);
	va_end(ap);
	if (n <= 0)
		return pos;
	if ((size_t)n >= cap - pos)
		return cap - 1u;
	return pos + (size_t)n;
}

size_t triband_occ_format_json(const struct triband_occ_snapshot *snap,
			       unsigned int bins_out,
			       char *buf, size_t cap)
{
	size_t pos = 0u;

	if (!buf || cap == 0u)
		return 0u;
	buf[0] = '\0';
	if (!snap || !snap->available) {
		pos = json_appendf(buf, cap, pos, "{\"available\":false,\"bands\":[]}");
		return pos;
	}
	if (bins_out != 16u && bins_out != 32u && bins_out != 64u)
		bins_out = 16u;

	pos = json_appendf(buf, cap, pos,
			   "{\"available\":true,\"version\":%u,\"state\":\"%s\","
			   "\"active_band\":%d,\"dsp_mask\":%u,\"period_ms\":%u,"
			   "\"updates\":%u,\"errors\":%u,\"bands\":[",
			   snap->version, state_str(snap->state),
			   snap->active_band, snap->dsp_mask, snap->period_ms,
			   snap->updates, snap->errors);

	for (uint32_t b = 0u; b < TRIBAND_OCC_BANDS; b++) {
		const struct triband_occ_band *bd = &snap->bands[b];
		unsigned int group = TRIBAND_OCC_BINS / bins_out;

		pos = json_appendf(buf, cap, pos,
				   "%s{\"band\":%u,\"id\":\"%s\",\"name\":\"%s\","
				   "\"valid\":%s,\"active\":%s,\"streaming\":%s,"
				   "\"window\":%s,\"stale\":%s,\"fresh\":%s,"
				   "\"learned\":%s,\"timeout\":%s,\"dsp_core\":%u,"
				   "\"icap_src\":%u,\"seq\":%u,\"lo_mhz\":%u,\"bw_mhz\":%u,"
				   "\"noise_floor_db\":%.1f,\"peak_db\":%.1f,"
				   "\"busy_pct\":%.1f,\"strong_pct\":%.1f,"
				   "\"snapshots\":%u,\"bins\":[",
				   b ? "," : "",
				   bd->band, band_id_str(bd->band), band_name_str(bd->band),
				   bd->valid ? "true" : "false",
				   bd->active ? "true" : "false",
				   bd->streaming ? "true" : "false",
				   bd->window_snap ? "true" : "false",
				   bd->stale ? "true" : "false",
				   bd->fresh ? "true" : "false",
				   bd->learned ? "true" : "false",
				   bd->timeout ? "true" : "false",
				   (unsigned int)bd->dsp_core,
				   (unsigned int)bd->icap_src,
				   bd->seq, bd->lo_mhz, bd->bw_mhz,
				   (double)bd->noise_floor_db, (double)bd->peak_db,
				   (double)bd->busy_pct, (double)bd->strong_pct,
				   bd->snapshots);

		for (unsigned int i = 0u; i < bins_out; i++) {
			float peak_bin = -128.0f;

			for (unsigned int j = 0u; j < group; j++) {
				float v = bd->bins_db[i * group + j];

				if (v > peak_bin)
					peak_bin = v;
			}
			pos = json_appendf(buf, cap, pos, "%s%.1f", i ? "," : "", (double)peak_bin);
		}
		pos = json_appendf(buf, cap, pos, "]}");
	}
	pos = json_appendf(buf, cap, pos, "]}");
	return pos;
}
