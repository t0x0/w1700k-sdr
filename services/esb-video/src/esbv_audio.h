/* SPDX-License-Identifier: MIT */
/*
 * ESB Video TDM Audio (254->1 / A5A5A5A5) & Datasheet-2.4G GFSK Audio Inspector/Decoder.
 *
 * Pure C11, zero external dependencies, strictly bounded RAM & stack frames (< 4 KiB).
 */
#ifndef ESBV_AUDIO_H
#define ESBV_AUDIO_H

#include <stddef.h>
#include <stdint.h>

struct esbv_packet;
struct esbv_sbuf;

#define ESBV_AUDIO_MAX_STREAMS    16
#define ESBV_AUDIO_PKT_RING       512u
#define ESBV_AUDIO_PKT_MAX_BYTES  32u
#define ESBV_AUDIO_LEN_BUCKETS    33
#define ESBV_AUDIO_DEFAULT_RATE   8000
#define ESBV_AUDIO_MIN_RATE       4000
#define ESBV_AUDIO_MAX_RATE       48000
#define ESBV_AUDIO_MAX_HDR_SKIP   8

enum esbv_audio_codec {
	ESBV_CODEC_AUTO = 0,
	ESBV_CODEC_IMA_ADPCM = 1,
	ESBV_CODEC_PCM_U8 = 2,
	ESBV_CODEC_PCM_S8 = 3,
	ESBV_CODEC_PCM_S16LE = 4,
	ESBV_CODEC_ULAW = 5,
	ESBV_CODEC_ALAW = 6,
};

struct esbv_ima_state {
	int16_t predictor;
	int8_t index;
};

struct esbv_audio_stats {
	char id[24];
	char source_kind[16]; /* "tdm_audio" or "esb_audio" */
	uint64_t audio_packets;
	uint64_t tdm_audio_packets;
	uint64_t esb_audio_packets;
	uint64_t audio_bytes;
	uint64_t raw_seq;     /* monotonic packet/chunk sequence for delta polling */
	uint32_t ring_packets;
	uint32_t ring_bytes;
	uint32_t ring_capacity;
	double packets_per_sec;
	double bytes_per_sec;
	enum esbv_audio_codec codec_guess;
	int codec_confidence; /* 0..100 */
	int sample_rate_hz;
	double rms_level;     /* 0.0..1.0 */
	double rms_db;        /* -96.0..0.0 */
	double peak_level;    /* 0.0..1.0 */
	int seq_header_detected;
	uint32_t len_hist[ESBV_AUDIO_LEN_BUCKETS];
	uint8_t last_channel;
	int8_t last_rssi;
	uint8_t last_payload[32];
	uint16_t last_payload_len;
	int64_t first_seen_ms;
	int64_t last_seen_ms;
};

struct esbv_audio_mgr;
typedef void (*esbv_audio_notify_cb)(void *ctx, const char *stream_id, uint64_t seq);

const char *esbv_audio_codec_name(enum esbv_audio_codec c);
int esbv_audio_codec_parse(const char *name, enum esbv_audio_codec *out);

void esbv_ima_state_init(struct esbv_ima_state *st);
int16_t esbv_ima_decode_nibble(struct esbv_ima_state *st, uint8_t nibble);
int16_t esbv_ulaw_decode(uint8_t u);
int16_t esbv_alaw_decode(uint8_t a);

size_t esbv_audio_decode_bytes(enum esbv_audio_codec codec,
			       struct esbv_ima_state *ima,
			       const uint8_t *raw, size_t raw_len,
			       int16_t *pcm_out, size_t pcm_cap_samples);

enum esbv_audio_codec esbv_audio_guess_codec(const uint8_t *raw, size_t raw_len,
					     int *out_confidence);

void esbv_audio_write_wav_hdr(uint8_t hdr[44], uint32_t sample_rate, uint32_t pcm_bytes);

struct esbv_audio_mgr *esbv_audio_mgr_new(esbv_audio_notify_cb on_audio, void *cb_ctx);
void esbv_audio_mgr_free(struct esbv_audio_mgr *m);
void esbv_audio_mgr_reset(struct esbv_audio_mgr *m);
void esbv_audio_mgr_ingest(struct esbv_audio_mgr *m, const struct esbv_packet *pkt, int is_video_tx);

/* Heap-allocated array of active audio stream stats (*out_count entries); caller frees. */
struct esbv_audio_stats *esbv_audio_mgr_stats(struct esbv_audio_mgr *m, int *out_count);
int esbv_audio_mgr_stream_stats(struct esbv_audio_mgr *m, const char *stream_id,
				struct esbv_audio_stats *out);
void esbv_audio_stats_to_json(struct esbv_sbuf *b, const struct esbv_audio_stats *as);

/*
 * Decode buffered audio packets strictly newer than `since_seq` into `pcm_out`.
 * Returns 1 if stream exists (even if 0 new samples), 0 if stream not found.
 */
int esbv_audio_mgr_read_pcm(struct esbv_audio_mgr *m, const char *stream_id,
			    enum esbv_audio_codec req_codec, int hdr_skip,
			    uint64_t since_seq, struct esbv_ima_state *ima_state,
			    int16_t *pcm_out, size_t pcm_cap_samples,
			    size_t *out_samples, uint64_t *out_next_seq,
			    enum esbv_audio_codec *out_resolved_codec,
			    int *out_sample_rate, double *out_rms);

#endif /* ESBV_AUDIO_H */
