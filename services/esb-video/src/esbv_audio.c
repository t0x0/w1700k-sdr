// SPDX-License-Identifier: MIT
/*
 * ESB Video TDM Audio (254->1 / A5A5A5A5) & Datasheet-2.4G GFSK Audio Inspector/Decoder.
 *
 * Detects non-video TDM audio bursts interleaved alongside ESB 4:2:0 JPEG streams
 * (A5A5A5A5 audio slots + continuation packets across 254->1 wrap, seq 0/255 TDM
 * control/audio slots, and non-JPEG FHSS media subframes) as well as standalone
 * 2.4 GHz GFSK ESB audio streams (Nordic nRF24/nRF52/BK2425).
 *
 * Provides pure-C11 decoders for IMA-ADPCM 4-bit, G.711 u-law, G.711 A-law,
 * 8-bit unsigned/signed PCM, and 16-bit LE PCM with waveform-smoothness auto-detect,
 * bounded per-stream packet rings, payload length histograms, and live RMS meters.
 */
#define _GNU_SOURCE
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "esbv.h"
#include "esbv_audio.h"

#define AUDIO_RATE_WIN_CAP   128
#define AUDIO_RATE_WIN_MS    2000
#define AUDIO_IDLE_GAP_SEC   0.015
#define AUDIO_GUESS_INTERVAL 8

/* Standard DVI / IMA-ADPCM step and index tables */
static const int16_t k_ima_step[89] = {
	7, 8, 9, 10, 11, 12, 13, 14, 16, 17,
	19, 21, 23, 25, 28, 31, 34, 37, 41, 45,
	50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
	130, 143, 157, 173, 190, 209, 230, 253, 279, 307,
	337, 371, 408, 449, 494, 544, 598, 658, 724, 796,
	876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
	2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358,
	5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899,
	15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767
};

static const int8_t k_ima_index_adj[16] = {
	-1, -1, -1, -1, 2, 4, 6, 8,
	-1, -1, -1, -1, 2, 4, 6, 8
};

/* ---- Codec names & parsers ---- */

const char *esbv_audio_codec_name(enum esbv_audio_codec c)
{
	switch (c) {
	case ESBV_CODEC_AUTO:      return "auto";
	case ESBV_CODEC_IMA_ADPCM: return "ima_adpcm";
	case ESBV_CODEC_PCM_U8:    return "pcm_u8";
	case ESBV_CODEC_PCM_S8:    return "pcm_s8";
	case ESBV_CODEC_PCM_S16LE: return "pcm_s16le";
	case ESBV_CODEC_ULAW:      return "ulaw";
	case ESBV_CODEC_ALAW:      return "alaw";
	default:                   return "auto";
	}
}

int esbv_audio_codec_parse(const char *name, enum esbv_audio_codec *out)
{
	if (!name || !name[0] || !out)
		return -1;
	if (!strcasecmp(name, "auto")) {
		*out = ESBV_CODEC_AUTO;
		return 0;
	}
	if (!strcasecmp(name, "ima_adpcm") || !strcasecmp(name, "ima") || !strcasecmp(name, "adpcm")) {
		*out = ESBV_CODEC_IMA_ADPCM;
		return 0;
	}
	if (!strcasecmp(name, "pcm_u8") || !strcasecmp(name, "u8")) {
		*out = ESBV_CODEC_PCM_U8;
		return 0;
	}
	if (!strcasecmp(name, "pcm_s8") || !strcasecmp(name, "s8")) {
		*out = ESBV_CODEC_PCM_S8;
		return 0;
	}
	if (!strcasecmp(name, "pcm_s16le") || !strcasecmp(name, "s16le") || !strcasecmp(name, "pcm16")) {
		*out = ESBV_CODEC_PCM_S16LE;
		return 0;
	}
	if (!strcasecmp(name, "ulaw") || !strcasecmp(name, "mulaw") || !strcasecmp(name, "g711u")) {
		*out = ESBV_CODEC_ULAW;
		return 0;
	}
	if (!strcasecmp(name, "alaw") || !strcasecmp(name, "g711a")) {
		*out = ESBV_CODEC_ALAW;
		return 0;
	}
	return -1;
}

/* ---- Pure codec decoders ---- */

void esbv_ima_state_init(struct esbv_ima_state *st)
{
	if (!st)
		return;
	st->predictor = 0;
	st->index = 0;
}

int16_t esbv_ima_decode_nibble(struct esbv_ima_state *st, uint8_t nibble)
{
	uint8_t code = nibble & 0x0fu;
	int idx = st->index;

	if (idx < 0)
		idx = 0;
	else if (idx > 88)
		idx = 88;

	int32_t step = (int32_t)k_ima_step[idx];
	int32_t diff = step >> 3;

	if (code & 4u)
		diff += step;
	if (code & 2u)
		diff += step >> 1;
	if (code & 1u)
		diff += step >> 2;

	int32_t pred = (int32_t)st->predictor;

	if (code & 8u)
		pred -= diff;
	else
		pred += diff;

	if (pred > 32767)
		pred = 32767;
	else if (pred < -32768)
		pred = -32768;

	idx += (int)k_ima_index_adj[code];
	if (idx < 0)
		idx = 0;
	else if (idx > 88)
		idx = 88;

	st->predictor = (int16_t)pred;
	st->index = (int8_t)idx;
	return (int16_t)pred;
}

int16_t esbv_ulaw_decode(uint8_t u)
{
	uint8_t v = (uint8_t)(~u);
	int sign = (v & 0x80u) != 0;
	int exp = (int)((v >> 4) & 0x07u);
	int mant = (int)(v & 0x0fu);
	int32_t t = ((mant << 3) + 0x84) << exp;

	t -= 0x84;
	return (int16_t)(sign ? -t : t);
}

int16_t esbv_alaw_decode(uint8_t a)
{
	uint8_t v = (uint8_t)(a ^ 0x55u);
	int sign = (v & 0x80u) != 0;
	int exp = (int)((v >> 4) & 0x07u);
	int mant = (int)(v & 0x0fu);
	int32_t t;

	if (exp == 0)
		t = (mant << 4) + 8;
	else
		t = ((mant << 4) + 0x108) << (exp - 1);

	/* ITU-T G.711 convention: bit 7 == 1 denotes positive after XOR 0x55 */
	return (int16_t)(sign ? t : -t);
}

size_t esbv_audio_decode_bytes(enum esbv_audio_codec codec,
			       struct esbv_ima_state *ima,
			       const uint8_t *raw, size_t raw_len,
			       int16_t *pcm_out, size_t pcm_cap_samples)
{
	if (!raw || raw_len == 0 || !pcm_out || pcm_cap_samples == 0)
		return 0;

	size_t out = 0;

	switch (codec) {
	case ESBV_CODEC_IMA_ADPCM: {
		struct esbv_ima_state local_ima;

		if (!ima) {
			esbv_ima_state_init(&local_ima);
			ima = &local_ima;
		}
		for (size_t i = 0; i < raw_len && out < pcm_cap_samples; i++) {
			pcm_out[out++] = esbv_ima_decode_nibble(ima, raw[i] & 0x0fu);
			if (out < pcm_cap_samples)
				pcm_out[out++] = esbv_ima_decode_nibble(ima, (uint8_t)(raw[i] >> 4));
		}
		break;
	}
	case ESBV_CODEC_PCM_U8:
		for (size_t i = 0; i < raw_len && out < pcm_cap_samples; i++) {
			int32_t s = ((int32_t)raw[i] - 128) * 256;

			pcm_out[out++] = (int16_t)s;
		}
		break;
	case ESBV_CODEC_PCM_S8:
		for (size_t i = 0; i < raw_len && out < pcm_cap_samples; i++) {
			int32_t s = (int32_t)(int8_t)raw[i] * 256;

			pcm_out[out++] = (int16_t)s;
		}
		break;
	case ESBV_CODEC_PCM_S16LE: {
		size_t pairs = raw_len / 2;

		for (size_t i = 0; i < pairs && out < pcm_cap_samples; i++) {
			uint16_t u = (uint16_t)raw[i * 2] | ((uint16_t)raw[i * 2 + 1] << 8);

			pcm_out[out++] = (int16_t)u;
		}
		break;
	}
	case ESBV_CODEC_ULAW:
		for (size_t i = 0; i < raw_len && out < pcm_cap_samples; i++)
			pcm_out[out++] = esbv_ulaw_decode(raw[i]);
		break;
	case ESBV_CODEC_ALAW:
		for (size_t i = 0; i < raw_len && out < pcm_cap_samples; i++)
			pcm_out[out++] = esbv_alaw_decode(raw[i]);
		break;
	case ESBV_CODEC_AUTO:
	default:
		return esbv_audio_decode_bytes(ESBV_CODEC_PCM_U8, ima, raw, raw_len,
					       pcm_out, pcm_cap_samples);
	}
	return out;
}

/* ---- Waveform smoothness codec auto-detector ---- */

static double score_pcm_smoothness(const int16_t *s, size_t n)
{
	if (!s || n < 12)
		return -10.0;

	double sum = 0.0;

	for (size_t i = 0; i < n; i++)
		sum += (double)s[i];
	double mean = sum / (double)n;

	double var = 0.0;
	double diff2 = 0.0;
	double d2_sum = 0.0;
	size_t clips = 0;
	size_t big_jumps = 0;

	for (size_t i = 0; i < n; i++) {
		double v = (double)s[i] - mean;

		var += v * v;
		if (s[i] >= 32000 || s[i] <= -32000)
			clips++;
		if (i > 0) {
			double d1 = (double)s[i] - (double)s[i - 1];

			diff2 += d1 * d1;
			if (fabs(d1) > 24000.0)
				big_jumps++;
		}
		if (i > 1) {
			double d2 = (double)s[i] - 2.0 * (double)s[i - 1] + (double)s[i - 2];

			d2_sum += d2 * d2;
		}
	}

	var /= (double)n;
	if (var < 2500.0) /* nearly flat/silence */
		return -2.0;

	diff2 /= (double)(n - 1);
	double r1 = 1.0 - 0.5 * (diff2 / var);

	if (r1 < -1.0)
		r1 = -1.0;
	else if (r1 > 1.0)
		r1 = 1.0;

	double d2_ratio = (diff2 > 1.0) ? ((d2_sum / (double)(n - 2)) / diff2) : 2.0;

	if (d2_ratio > 4.0)
		d2_ratio = 4.0;

	double dc_pen = fabs(mean) / 32768.0;
	double clip_frac = (double)clips / (double)n;
	double jump_frac = (double)big_jumps / (double)(n - 1);

	return r1 - 0.30 * d2_ratio - 0.65 * dc_pen - 1.60 * jump_frac - 0.90 * clip_frac;
}

enum esbv_audio_codec esbv_audio_guess_codec(const uint8_t *raw, size_t raw_len,
					     int *out_confidence)
{
	static const enum esbv_audio_codec cands[] = {
		ESBV_CODEC_IMA_ADPCM,
		ESBV_CODEC_PCM_U8,
		ESBV_CODEC_PCM_S8,
		ESBV_CODEC_PCM_S16LE,
		ESBV_CODEC_ULAW,
		ESBV_CODEC_ALAW,
	};

	if (out_confidence)
		*out_confidence = 0;
	if (!raw || raw_len < 16)
		return ESBV_CODEC_IMA_ADPCM;

	size_t use_len = raw_len > 256 ? 256 : raw_len;
	int16_t tmp[512]; /* 1 KiB stack */
	enum esbv_audio_codec best = ESBV_CODEC_IMA_ADPCM;
	double best_score = -1e9;
	double second_score = -1e9;

	for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
		struct esbv_ima_state ima;

		esbv_ima_state_init(&ima);
		size_t ns = esbv_audio_decode_bytes(cands[i], &ima, raw, use_len,
						    tmp, sizeof(tmp) / sizeof(tmp[0]));
		double sc = score_pcm_smoothness(tmp, ns);

		if (sc > best_score) {
			second_score = best_score;
			best_score = sc;
			best = cands[i];
		} else if (sc > second_score) {
			second_score = sc;
		}
	}

	if (out_confidence) {
		double margin = best_score - second_score;
		int conf = 35;

		if (best_score > 0.25) {
			conf = 50 + (int)(best_score * 35.0) + (int)(margin * 40.0);
		} else if (best_score > -0.5) {
			conf = 30 + (int)((best_score + 0.5) * 25.0);
		} else {
			conf = 20;
		}
		if (conf < 15)
			conf = 15;
		if (conf > 99)
			conf = 99;
		*out_confidence = conf;
	}
	return best;
}

/* ---- WAV header writer ---- */

static void wr_u16_le(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr_u32_le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

void esbv_audio_write_wav_hdr(uint8_t hdr[44], uint32_t sample_rate, uint32_t pcm_bytes)
{
	if (!hdr)
		return;
	if (sample_rate < ESBV_AUDIO_MIN_RATE || sample_rate > ESBV_AUDIO_MAX_RATE)
		sample_rate = ESBV_AUDIO_DEFAULT_RATE;
	memcpy(hdr + 0, "RIFF", 4);
	wr_u32_le(hdr + 4, 36u + pcm_bytes);
	memcpy(hdr + 8, "WAVE", 4);
	memcpy(hdr + 12, "fmt ", 4);
	wr_u32_le(hdr + 16, 16u);                  /* PCM fmt chunk size */
	wr_u16_le(hdr + 20, 1u);                   /* PCM format */
	wr_u16_le(hdr + 22, 1u);                   /* Mono */
	wr_u32_le(hdr + 24, sample_rate);          /* Sample rate */
	wr_u32_le(hdr + 28, sample_rate * 2u);     /* Byte rate (16-bit mono) */
	wr_u16_le(hdr + 32, 2u);                   /* Block align */
	wr_u16_le(hdr + 34, 16u);                  /* Bits per sample */
	memcpy(hdr + 36, "data", 4);
	wr_u32_le(hdr + 40, pcm_bytes);
}

/* ---- Bounded per-stream audio inspector & ring manager ---- */

struct audio_pkt_slot {
	uint64_t seq;
	uint16_t len;
	uint8_t data[ESBV_AUDIO_PKT_MAX_BYTES];
};

struct rate_sample {
	int64_t ms;
	uint16_t bytes;
};

struct audio_stream {
	char id[24];
	char source_kind[16];

	/* Video-TDM framing state (tracks A5A5A5A5 bursts & 254->1 wraps cleanly) */
	int seen_video_markers;
	int in_tdm_audio;
	double tdm_audio_start_ts;
	double tdm_audio_last_ts;

	/* Standalone ESB 1-byte seq header auto-detector */
	int has_prev_b0;
	uint8_t prev_b0;
	int seq_streak;
	int seq_header_detected;

	/* Bounded packet ring */
	struct audio_pkt_slot ring[ESBV_AUDIO_PKT_RING];
	uint32_t ring_head;
	uint32_t ring_count;
	uint32_t ring_bytes;
	uint64_t next_seq; /* 1-based monotonic packet seq */

	/* Stats & rolling rate window */
	uint64_t audio_packets;
	uint64_t tdm_audio_packets;
	uint64_t esb_audio_packets;
	uint64_t audio_bytes;
	uint32_t len_hist[ESBV_AUDIO_LEN_BUCKETS];
	struct rate_sample rate_win[AUDIO_RATE_WIN_CAP];
	int rate_head;
	int rate_count;

	/* Auto-detected codec & level meter */
	enum esbv_audio_codec codec_guess;
	int codec_confidence;
	int sample_rate_hz;
	double rms_level;
	double rms_db;
	double peak_level;
	uint64_t last_guess_pkt;

	uint8_t last_channel;
	int8_t last_rssi;
	uint8_t last_payload[32];
	uint16_t last_payload_len;
	int64_t first_seen_ms;
	int64_t last_seen_ms;
};

struct esbv_audio_mgr {
	pthread_mutex_t mu;
	struct audio_stream *streams[ESBV_AUDIO_MAX_STREAMS];
	int count;
	esbv_audio_notify_cb on_audio;
	void *cb_ctx;
};

struct esbv_audio_mgr *esbv_audio_mgr_new(esbv_audio_notify_cb on_audio, void *cb_ctx)
{
	struct esbv_audio_mgr *m = calloc(1, sizeof(*m));

	if (!m)
		return NULL;
	pthread_mutex_init(&m->mu, NULL);
	m->on_audio = on_audio;
	m->cb_ctx = cb_ctx;
	return m;
}

void esbv_audio_mgr_free(struct esbv_audio_mgr *m)
{
	if (!m)
		return;
	pthread_mutex_lock(&m->mu);
	for (int i = 0; i < m->count; i++) {
		free(m->streams[i]);
		m->streams[i] = NULL;
	}
	m->count = 0;
	pthread_mutex_unlock(&m->mu);
	pthread_mutex_destroy(&m->mu);
	free(m);
}

void esbv_audio_mgr_reset(struct esbv_audio_mgr *m)
{
	if (!m)
		return;
	pthread_mutex_lock(&m->mu);
	for (int i = 0; i < m->count; i++) {
		free(m->streams[i]);
		m->streams[i] = NULL;
	}
	m->count = 0;
	pthread_mutex_unlock(&m->mu);
}

static struct audio_stream *find_stream_locked(struct esbv_audio_mgr *m, const char *id)
{
	for (int i = 0; i < m->count; i++) {
		if (strcmp(m->streams[i]->id, id) == 0)
			return m->streams[i];
	}
	return NULL;
}

static struct audio_stream *get_or_create_stream_locked(struct esbv_audio_mgr *m, const char *id,
							const char *kind, int64_t now_ms)
{
	struct audio_stream *st = find_stream_locked(m, id);

	if (st)
		return st;

	/* Allocate before mutating m->count or evicting an existing LRU slot */
	st = calloc(1, sizeof(*st));
	if (!st)
		return NULL;
	snprintf(st->id, sizeof(st->id), "%s", id);
	snprintf(st->source_kind, sizeof(st->source_kind), "%s", kind);
	st->codec_guess = ESBV_CODEC_IMA_ADPCM;
	st->sample_rate_hz = ESBV_AUDIO_DEFAULT_RATE;
	st->rms_db = -96.0;
	st->first_seen_ms = now_ms;
	st->last_seen_ms = now_ms;

	int slot = -1;

	if (m->count < ESBV_AUDIO_MAX_STREAMS) {
		slot = m->count++;
	} else {
		/* Evict least-recently-seen stream */
		int oldest = 0;

		for (int i = 1; i < m->count; i++) {
			if (m->streams[i]->last_seen_ms < m->streams[oldest]->last_seen_ms)
				oldest = i;
		}
		free(m->streams[oldest]);
		slot = oldest;
	}

	m->streams[slot] = st;
	return st;
}

static int has_jpeg_marker(const uint8_t *buf, size_t len)
{
	if (!buf || len < 2)
		return 0;
	for (size_t i = 0; i + 1 < len; i++) {
		if (buf[i] == 0xffu) {
			uint8_t b1 = buf[i + 1];

			if (b1 == 0xd9u || (b1 >= 0xd0u && b1 <= 0xd7u))
				return 1;
		}
	}
	return 0;
}

static int is_padding_bytes(const uint8_t *buf, size_t len)
{
	if (!buf || len == 0)
		return 1;
	uint8_t first = buf[0];

	if (first != 0x00u && first != 0x5au && first != 0xa5u && first != 0xffu)
		return 0;
	for (size_t i = 1; i < len; i++) {
		if (buf[i] != first)
			return 0;
	}
	return 1;
}

static void update_codec_and_rms_locked(struct audio_stream *st, int hdr_skip_eff)
{
	/* Collect up to 256 most recent raw audio bytes from the packet ring */
	uint8_t raw[256];
	size_t raw_len = 0;
	uint32_t take = st->ring_count > 16 ? 16 : st->ring_count;
	uint32_t start = (st->ring_head + ESBV_AUDIO_PKT_RING - take) % ESBV_AUDIO_PKT_RING;

	for (uint32_t i = 0; i < take && raw_len < sizeof(raw); i++) {
		const struct audio_pkt_slot *sl = &st->ring[(start + i) % ESBV_AUDIO_PKT_RING];
		size_t skip = (hdr_skip_eff > 0 && (size_t)hdr_skip_eff < sl->len)
			      ? (size_t)hdr_skip_eff : 0;
		size_t avail = sl->len - skip;

		if (avail > sizeof(raw) - raw_len)
			avail = sizeof(raw) - raw_len;
		if (avail > 0) {
			memcpy(raw + raw_len, sl->data + skip, avail);
			raw_len += avail;
		}
	}
	if (raw_len < 4)
		return;

	if (raw_len >= 16 && (st->audio_packets < 16 ||
			      st->audio_packets - st->last_guess_pkt >= AUDIO_GUESS_INTERVAL)) {
		st->codec_guess = esbv_audio_guess_codec(raw, raw_len, &st->codec_confidence);
		st->last_guess_pkt = st->audio_packets;
	}

	int16_t pcm[512];
	struct esbv_ima_state ima;

	esbv_ima_state_init(&ima);
	size_t ns = esbv_audio_decode_bytes(st->codec_guess, &ima, raw, raw_len,
					    pcm, sizeof(pcm) / sizeof(pcm[0]));
	if (ns == 0)
		return;

	double sq = 0.0;
	int32_t pk = 0;

	for (size_t i = 0; i < ns; i++) {
		int32_t v = (int32_t)pcm[i];
		int32_t av = v < 0 ? -v : v;

		if (av > pk)
			pk = av;
		double f = (double)v / 32768.0;

		sq += f * f;
	}
	double rms = sqrt(sq / (double)ns);
	double peak = (double)pk / 32768.0;

	if (rms > 1.0)
		rms = 1.0;
	if (peak > 1.0)
		peak = 1.0;
	st->rms_level = rms;
	st->peak_level = peak;
	st->rms_db = (rms > 1.58489e-5) ? (20.0 * log10(rms)) : -96.0;
}

static void push_audio_chunk_locked(struct audio_stream *st, const struct esbv_packet *pkt,
				    const uint8_t *chunk, size_t chunk_len, int is_tdm)
{
	int64_t now_ms = pkt->received_at_ms > 0 ? pkt->received_at_ms : esbv_now_utc_ms();

	st->audio_packets++;
	if (is_tdm) {
		st->tdm_audio_packets++;
		snprintf(st->source_kind, sizeof(st->source_kind), "tdm_audio");
	} else {
		st->esb_audio_packets++;
	}
	st->last_channel = pkt->channel;
	st->last_rssi = pkt->rssi;
	st->last_seen_ms = now_ms;

	size_t hist_idx = chunk_len < (ESBV_AUDIO_LEN_BUCKETS - 1)
			  ? chunk_len : (ESBV_AUDIO_LEN_BUCKETS - 1);
	st->len_hist[hist_idx]++;

	st->rate_win[st->rate_head].ms = now_ms;
	st->rate_win[st->rate_head].bytes = (uint16_t)(chunk_len > 65535 ? 65535 : chunk_len);
	st->rate_head = (st->rate_head + 1) % AUDIO_RATE_WIN_CAP;
	if (st->rate_count < AUDIO_RATE_WIN_CAP)
		st->rate_count++;

	if (chunk && chunk_len > 0) {
		size_t store = chunk_len > ESBV_AUDIO_PKT_MAX_BYTES
			       ? ESBV_AUDIO_PKT_MAX_BYTES : chunk_len;

		st->audio_bytes += store;
		memcpy(st->last_payload, chunk, store);
		st->last_payload_len = (uint16_t)store;

		if (st->ring_count == ESBV_AUDIO_PKT_RING)
			st->ring_bytes -= st->ring[st->ring_head].len;
		else
			st->ring_count++;

		st->next_seq++;
		struct audio_pkt_slot *sl = &st->ring[st->ring_head];

		sl->seq = st->next_seq;
		sl->len = (uint16_t)store;
		memcpy(sl->data, chunk, store);
		st->ring_bytes += (uint32_t)store;
		st->ring_head = (st->ring_head + 1) % ESBV_AUDIO_PKT_RING;

		/* Auto-detect 1-byte monotonic sequence header on standalone ESB audio */
		if (!is_tdm && store >= 4) {
			uint8_t b0 = chunk[0];

			if (st->has_prev_b0) {
				uint8_t diff = (uint8_t)(b0 - st->prev_b0);

				if (diff >= 1 && diff <= 3) {
					if (st->seq_streak < 32)
						st->seq_streak++;
					if (st->seq_streak >= 4)
						st->seq_header_detected = 1;
				} else {
					st->seq_streak = 0;
				}
			}
			st->prev_b0 = b0;
			st->has_prev_b0 = 1;
		}

		int eff_skip = (!is_tdm && st->seq_header_detected) ? 1 : 0;

		update_codec_and_rms_locked(st, eff_skip);
	}
}

void esbv_audio_mgr_ingest(struct esbv_audio_mgr *m, const struct esbv_packet *pkt, int is_video_tx)
{
	if (!m || !pkt || !pkt->device_id[0] || pkt->stored_payload_len == 0)
		return;

	const uint8_t *pl = pkt->payload;
	size_t plen = pkt->stored_payload_len;
	int64_t now_ms = pkt->received_at_ms > 0 ? pkt->received_at_ms : esbv_now_utc_ms();

	/* Ignore HID / ACK / empty control packets */
	if (strncmp(pkt->decoded.kind, "hid_", 4) == 0 ||
	    strcmp(pkt->decoded.kind, "ack") == 0 ||
	    strcmp(pkt->decoded.kind, "empty") == 0 ||
	    strcmp(pkt->decoded.kind, "fhss_pad") == 0)
		return;

	int notify = 0;
	char notify_id[24] = "";
	uint64_t notify_seq = 0;

	pthread_mutex_lock(&m->mu);

	/* Path 1: 32-byte VIDEO257 or Legacy ShockBurst video/TDM audio stream */
	if (plen == 32 && ((pkt->flags & ESBV_FLAG_VIDEO257) || !pkt->is_esb)) {
		uint8_t seq = pl[0];
		const uint8_t *shifted = pl + 1;
		uint8_t tmp[32];

		if ((pkt->flags & ESBV_FLAG_VIDEO257) == 0 && (pl[0] & 0x80u) != 0) {
			uint8_t lb = (uint8_t)((pkt->crc >> 15) & 1u);

			for (int i = 0; i < 32; i++) {
				uint8_t nxt = (i < 31) ? (uint8_t)(pl[i + 1] >> 7) : lb;

				tmp[i] = (uint8_t)((pl[i] << 1) | nxt);
			}
			seq = tmp[0];
			shifted = tmp + 1;
		}

		int is_vid_start = (shifted[0] == 0x5au && shifted[1] == 0x5au &&
				    shifted[2] == 0x5au && shifted[3] == 0x5au);
		int is_aud_start = (shifted[0] == 0xa5u && shifted[1] == 0xa5u &&
				    shifted[2] == 0xa5u && shifted[3] == 0xa5u);
		int is_jpeg_mk = (!is_vid_start && !is_aud_start && has_jpeg_marker(shifted, 31));

		struct audio_stream *st = find_stream_locked(m, pkt->device_id);

		if (is_vid_start) {
			if (st) {
				st->seen_video_markers = 1;
				st->in_tdm_audio = 0;
			}
			pthread_mutex_unlock(&m->mu);
			return;
		}

		if (is_aud_start) {
			st = get_or_create_stream_locked(m, pkt->device_id, "tdm_audio", now_ms);
			if (st) {
				st->in_tdm_audio = 1;
				st->tdm_audio_start_ts = pkt->timestamp;
				st->tdm_audio_last_ts = pkt->timestamp;
				/*
				 * If the 27 bytes after A5A5A5A5 carry real audio payload, push them;
				 * if pure sync-marker padding (all 0x00/0x5A/0xA5/0xFF), count packet
				 * without injecting a DC glitch into the PCM buffer.
				 */
				if (!is_padding_bytes(shifted + 4, 27))
					push_audio_chunk_locked(st, pkt, shifted + 4, 27, 1);
				else
					push_audio_chunk_locked(st, pkt, NULL, 0, 1);
				notify = 1;
				snprintf(notify_id, sizeof(notify_id), "%s", st->id);
				notify_seq = st->next_seq;
			}
			pthread_mutex_unlock(&m->mu);
			if (notify && m->on_audio)
				m->on_audio(m->cb_ctx, notify_id, notify_seq);
			return;
		}

		if (st && st->in_tdm_audio) {
			double dt_prev = pkt->timestamp - st->tdm_audio_last_ts;
			double dt_start = pkt->timestamp - st->tdm_audio_start_ts;

			if ((dt_prev > AUDIO_IDLE_GAP_SEC && dt_prev < 1e6) ||
			    (is_jpeg_mk && dt_start > 0.008)) {
				st->in_tdm_audio = 0;
			} else {
				st->tdm_audio_last_ts = pkt->timestamp;
				push_audio_chunk_locked(st, pkt, shifted, 31, 1);
				notify = 1;
				snprintf(notify_id, sizeof(notify_id), "%s", st->id);
				notify_seq = st->next_seq;
				pthread_mutex_unlock(&m->mu);
				if (notify && m->on_audio)
					m->on_audio(m->cb_ctx, notify_id, notify_seq);
				return;
			}
		}

		/*
		 * Out-of-band TDM audio/control slot: seq 0 or 255 sits outside the 1..254
		 * video sequence ring (254->1 wrap). Capture non-JPEG payloads on seq 0/255.
		 */
		if ((seq == 0u || seq == 255u) && !is_jpeg_mk && !is_padding_bytes(shifted, 31)) {
			st = get_or_create_stream_locked(m, pkt->device_id, "tdm_audio", now_ms);
			if (st) {
				push_audio_chunk_locked(st, pkt, shifted, 31, 1);
				notify = 1;
				snprintf(notify_id, sizeof(notify_id), "%s", st->id);
				notify_seq = st->next_seq;
			}
			pthread_mutex_unlock(&m->mu);
			if (notify && m->on_audio)
				m->on_audio(m->cb_ctx, notify_id, notify_seq);
			return;
		}

		if (is_jpeg_mk && st)
			st->seen_video_markers = 1;

		/* Non-video ShockBurst stream (never seen video markers & not classified video TX) */
		if (!is_video_tx && !is_jpeg_mk && (!st || !st->seen_video_markers) &&
		    (pkt->flags & ESBV_FLAG_VIDEO257) == 0) {
			st = get_or_create_stream_locked(m, pkt->device_id, "esb_audio", now_ms);
			if (st) {
				push_audio_chunk_locked(st, pkt, pl, plen, 0);
				notify = 1;
				snprintf(notify_id, sizeof(notify_id), "%s", st->id);
				notify_seq = st->next_seq;
			}
		}
		pthread_mutex_unlock(&m->mu);
		if (notify && m->on_audio)
			m->on_audio(m->cb_ctx, notify_id, notify_seq);
		return;
	}

	/*
	 * Path 2: FHSS non-JPEG media subframe (0f/1e/2d/3c...).
	 * If this device is already an active standalone ESB audio stream (e.g. a 1-byte
	 * sequence counter rolling past 0x0f/0x1e/...), let Path 3 handle it cleanly so
	 * packet framing and source_kind stay consistent across 0x00..0xFF.
	 */
	if (strcmp(pkt->decoded.kind, "fhss_data") == 0 && plen >= 8 &&
	    !has_jpeg_marker(pl + 1, plen - 1) && !is_padding_bytes(pl + 1, plen - 1)) {
		struct audio_stream *existing = find_stream_locked(m, pkt->device_id);

		if (!existing || existing->esb_audio_packets == 0 ||
		    existing->tdm_audio_packets > 0) {
			struct audio_stream *st = get_or_create_stream_locked(m, pkt->device_id,
									      "tdm_audio", now_ms);
			if (st) {
				push_audio_chunk_locked(st, pkt, pl + 1, plen - 1, 1);
				notify = 1;
				snprintf(notify_id, sizeof(notify_id), "%s", st->id);
				notify_seq = st->next_seq;
			}
			pthread_mutex_unlock(&m->mu);
			if (notify && m->on_audio)
				m->on_audio(m->cb_ctx, notify_id, notify_seq);
			return;
		}
	}

	/* Path 3: Standalone 2.4 GHz GFSK ESB audio stream (Nordic nRF24/nRF52/BK2425, >= 8 B) */
	if (plen >= 8 &&
	    (strcmp(pkt->decoded.kind, "raw") == 0 ||
	     strcmp(pkt->decoded.kind, "fhss_data") == 0) &&
	    !has_jpeg_marker(pl, plen)) {
		struct audio_stream *st = find_stream_locked(m, pkt->device_id);

		if (st && st->seen_video_markers) {
			pthread_mutex_unlock(&m->mu);
			return;
		}
		st = get_or_create_stream_locked(m, pkt->device_id, "esb_audio", now_ms);
		if (st) {
			push_audio_chunk_locked(st, pkt, pl, plen, 0);
			notify = 1;
			snprintf(notify_id, sizeof(notify_id), "%s", st->id);
			notify_seq = st->next_seq;
		}
	}

	pthread_mutex_unlock(&m->mu);
	if (notify && m->on_audio)
		m->on_audio(m->cb_ctx, notify_id, notify_seq);
}

static void fill_stats_locked(const struct audio_stream *st, int64_t now_ms,
			      struct esbv_audio_stats *out)
{
	memset(out, 0, sizeof(*out));
	snprintf(out->id, sizeof(out->id), "%s", st->id);
	snprintf(out->source_kind, sizeof(out->source_kind), "%s", st->source_kind);
	out->audio_packets = st->audio_packets;
	out->tdm_audio_packets = st->tdm_audio_packets;
	out->esb_audio_packets = st->esb_audio_packets;
	out->audio_bytes = st->audio_bytes;
	out->raw_seq = st->next_seq;
	out->ring_packets = st->ring_count;
	out->ring_bytes = st->ring_bytes;
	out->ring_capacity = ESBV_AUDIO_PKT_RING * ESBV_AUDIO_PKT_MAX_BYTES;

	int win_pkts = 0;
	uint64_t win_bytes = 0;
	int64_t oldest_ms = now_ms;

	for (int i = 0; i < st->rate_count; i++) {
		int idx = (st->rate_head - 1 - i + AUDIO_RATE_WIN_CAP) % AUDIO_RATE_WIN_CAP;
		int64_t age = now_ms - st->rate_win[idx].ms;

		if (age >= 0 && age <= AUDIO_RATE_WIN_MS) {
			win_pkts++;
			win_bytes += st->rate_win[idx].bytes;
			if (st->rate_win[idx].ms < oldest_ms)
				oldest_ms = st->rate_win[idx].ms;
		}
	}
	double span_s = (double)(now_ms - oldest_ms) / 1000.0;

	if (span_s < 0.25)
		span_s = 1.0;
	if (win_pkts > 0) {
		out->packets_per_sec = (double)((int)((double)win_pkts / span_s * 10.0)) / 10.0;
		out->bytes_per_sec = (double)((int)((double)win_bytes / span_s * 10.0)) / 10.0;
	}

	out->codec_guess = st->codec_guess;
	out->codec_confidence = st->codec_confidence;
	out->sample_rate_hz = st->sample_rate_hz;
	out->rms_level = st->rms_level;
	out->rms_db = st->rms_db;
	out->peak_level = st->peak_level;
	out->seq_header_detected = st->seq_header_detected;
	memcpy(out->len_hist, st->len_hist, sizeof(out->len_hist));
	out->last_channel = st->last_channel;
	out->last_rssi = st->last_rssi;
	out->last_payload_len = st->last_payload_len;
	if (st->last_payload_len > 0)
		memcpy(out->last_payload, st->last_payload, st->last_payload_len);
	out->first_seen_ms = st->first_seen_ms;
	out->last_seen_ms = st->last_seen_ms;
}

struct esbv_audio_stats *esbv_audio_mgr_stats(struct esbv_audio_mgr *m, int *out_count)
{
	if (out_count)
		*out_count = 0;
	if (!m)
		return NULL;

	int64_t now_ms = esbv_now_utc_ms();

	pthread_mutex_lock(&m->mu);
	int n = m->count;
	struct esbv_audio_stats *res = n > 0 ? calloc((size_t)n, sizeof(*res)) : NULL;

	if (res) {
		for (int i = 0; i < n; i++)
			fill_stats_locked(m->streams[i], now_ms, &res[i]);
		if (out_count)
			*out_count = n;
	}
	pthread_mutex_unlock(&m->mu);
	return res;
}

int esbv_audio_mgr_stream_stats(struct esbv_audio_mgr *m, const char *stream_id,
				struct esbv_audio_stats *out)
{
	if (!m || !stream_id || !stream_id[0] || !out)
		return 0;
	int64_t now_ms = esbv_now_utc_ms();

	pthread_mutex_lock(&m->mu);
	struct audio_stream *st = find_stream_locked(m, stream_id);
	int found = 0;

	if (st) {
		fill_stats_locked(st, now_ms, out);
		found = 1;
	}
	pthread_mutex_unlock(&m->mu);
	return found;
}

int esbv_audio_mgr_read_pcm(struct esbv_audio_mgr *m, const char *stream_id,
			    enum esbv_audio_codec req_codec, int hdr_skip,
			    uint64_t since_seq, struct esbv_ima_state *ima_state,
			    int16_t *pcm_out, size_t pcm_cap_samples,
			    size_t *out_samples, uint64_t *out_next_seq,
			    enum esbv_audio_codec *out_resolved_codec,
			    int *out_sample_rate, double *out_rms)
{
	if (out_samples)
		*out_samples = 0;
	if (out_next_seq)
		*out_next_seq = since_seq;
	if (out_resolved_codec)
		*out_resolved_codec = ESBV_CODEC_IMA_ADPCM;
	if (out_sample_rate)
		*out_sample_rate = ESBV_AUDIO_DEFAULT_RATE;
	if (out_rms)
		*out_rms = 0.0;
	if (!m || !stream_id || !stream_id[0] || !pcm_out || pcm_cap_samples == 0)
		return 0;

	pthread_mutex_lock(&m->mu);
	struct audio_stream *st = find_stream_locked(m, stream_id);

	if (!st) {
		pthread_mutex_unlock(&m->mu);
		return 0;
	}

	enum esbv_audio_codec codec = (req_codec == ESBV_CODEC_AUTO)
				      ? st->codec_guess : req_codec;
	int eff_skip = hdr_skip;

	if (eff_skip < 0)
		eff_skip = (strcmp(st->source_kind, "esb_audio") == 0 && st->seq_header_detected) ? 1 : 0;
	if (eff_skip > ESBV_AUDIO_MAX_HDR_SKIP)
		eff_skip = ESBV_AUDIO_MAX_HDR_SKIP;

	struct esbv_ima_state local_ima;

	if (!ima_state) {
		esbv_ima_state_init(&local_ima);
		ima_state = &local_ima;
	}

	size_t written = 0;
	uint64_t last_seq = since_seq;
	uint32_t cnt = st->ring_count;
	uint32_t start = (st->ring_head + ESBV_AUDIO_PKT_RING - cnt) % ESBV_AUDIO_PKT_RING;

	for (uint32_t i = 0; i < cnt && written < pcm_cap_samples; i++) {
		const struct audio_pkt_slot *sl = &st->ring[(start + i) % ESBV_AUDIO_PKT_RING];

		if (sl->seq <= since_seq)
			continue;
		size_t skip = (eff_skip > 0 && (size_t)eff_skip < sl->len)
			      ? (size_t)eff_skip : 0;
		size_t pay_len = sl->len - skip;

		if (pay_len > 0) {
			size_t need = (codec == ESBV_CODEC_IMA_ADPCM) ? (pay_len * 2)
				    : (codec == ESBV_CODEC_PCM_S16LE) ? (pay_len / 2)
				    : pay_len;

			if (written + need > pcm_cap_samples)
				break;
			written += esbv_audio_decode_bytes(codec, ima_state,
							   sl->data + skip, pay_len,
							   pcm_out + written,
							   pcm_cap_samples - written);
		}
		last_seq = sl->seq;
	}

	if (out_samples)
		*out_samples = written;
	if (out_next_seq)
		*out_next_seq = last_seq;
	if (out_resolved_codec)
		*out_resolved_codec = codec;
	if (out_sample_rate)
		*out_sample_rate = st->sample_rate_hz;
	if (out_rms) {
		if (written > 0) {
			double sq = 0.0;

			for (size_t i = 0; i < written; i++) {
				double f = (double)pcm_out[i] / 32768.0;

				sq += f * f;
			}
			*out_rms = sqrt(sq / (double)written);
		} else {
			*out_rms = st->rms_level;
		}
	}

	pthread_mutex_unlock(&m->mu);
	return 1;
}

void esbv_audio_stats_to_json(struct esbv_sbuf *b, const struct esbv_audio_stats *as)
{
	char first_iso[32], last_iso[32];

	esbv_format_iso8601_ms(as->first_seen_ms, first_iso, sizeof(first_iso));
	esbv_format_iso8601_ms(as->last_seen_ms, last_iso, sizeof(last_iso));

	esbv_sbuf_puts(b, "{\"id\":");
	esbv_sbuf_json_str(b, as->id);
	esbv_sbuf_puts(b, ",\"device_id\":");
	esbv_sbuf_json_str(b, as->id);
	esbv_sbuf_puts(b, ",\"source_kind\":");
	esbv_sbuf_json_str(b, as->source_kind);
	esbv_sbuf_printf(b,
			 ",\"audio_packets\":%llu,\"tdm_audio_packets\":%llu,"
			 "\"esb_audio_packets\":%llu,\"audio_bytes\":%llu,"
			 "\"raw_seq\":%llu,\"ring_packets\":%u,\"ring_bytes\":%u,"
			 "\"ring_capacity\":%u,\"packets_per_sec\":%.1f,\"bytes_per_sec\":%.1f,"
			 "\"codec_guess\":",
			 (unsigned long long)as->audio_packets,
			 (unsigned long long)as->tdm_audio_packets,
			 (unsigned long long)as->esb_audio_packets,
			 (unsigned long long)as->audio_bytes,
			 (unsigned long long)as->raw_seq,
			 as->ring_packets, as->ring_bytes, as->ring_capacity,
			 as->packets_per_sec, as->bytes_per_sec);
	esbv_sbuf_json_str(b, esbv_audio_codec_name(as->codec_guess));
	esbv_sbuf_printf(b,
			 ",\"codec_confidence\":%d,\"sample_rate_hz\":%d,"
			 "\"rms_level\":%.4f,\"rms_db\":%.1f,\"peak_level\":%.4f,"
			 "\"seq_header_detected\":%s,\"last_channel\":%u,\"last_rssi\":%d,"
			 "\"len_histogram\":{",
			 as->codec_confidence, as->sample_rate_hz,
			 as->rms_level, as->rms_db, as->peak_level,
			 as->seq_header_detected ? "true" : "false",
			 (unsigned)as->last_channel, (int)as->last_rssi);

	int first = 1;

	for (int i = 0; i < ESBV_AUDIO_LEN_BUCKETS; i++) {
		if (as->len_hist[i] == 0)
			continue;
		if (!first)
			esbv_sbuf_putc(b, ',');
		first = 0;
		esbv_sbuf_printf(b, "\"%d\":%u", i, as->len_hist[i]);
	}
	esbv_sbuf_puts(b, "},\"last_payload_hex\":");
	esbv_sbuf_json_hex(b, as->last_payload, as->last_payload_len);
	esbv_sbuf_printf(b, ",\"first_seen\":\"%s\",\"last_seen\":\"%s\"}", first_iso, last_iso);
}
