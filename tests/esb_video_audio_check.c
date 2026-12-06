// SPDX-License-Identifier: MIT
/*
 * C11 unit & fuzz/bounds test harness for T2-04 (esbv_audio.c).
 * Built and executed under ASAN+UBSAN and strict -Os -Wall -Wextra -Werror -Wstack-usage=16384.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esbv.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static const int16_t k_enc_step[89] = {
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

static const int8_t k_enc_idx[16] = {
	-1, -1, -1, -1, 2, 4, 6, 8,
	-1, -1, -1, -1, 2, 4, 6, 8
};

static uint8_t ima_encode_nibble(struct esbv_ima_state *st, int16_t sample)
{
	int32_t diff = (int32_t)sample - (int32_t)st->predictor;
	uint8_t code = 0;

	if (diff < 0) {
		code = 8;
		diff = -diff;
	}
	int32_t step = k_enc_step[st->index];
	int32_t delta = step >> 3;

	if (diff >= step) {
		code |= 4;
		diff -= step;
		delta += step;
	}
	if (diff >= (step >> 1)) {
		code |= 2;
		diff -= step >> 1;
		delta += step >> 1;
	}
	if (diff >= (step >> 2)) {
		code |= 1;
		delta += step >> 2;
	}
	int32_t pred = (int32_t)st->predictor + ((code & 8) ? -delta : delta);

	if (pred > 32767)
		pred = 32767;
	else if (pred < -32768)
		pred = -32768;
	int idx = (int)st->index + (int)k_enc_idx[code];

	if (idx < 0)
		idx = 0;
	else if (idx > 88)
		idx = 88;
	st->predictor = (int16_t)pred;
	st->index = (int8_t)idx;
	return code;
}

static uint8_t ulaw_encode(int16_t pcm)
{
	int sign = 0;
	int32_t s = pcm;

	if (s < 0) {
		sign = 0x80;
		s = -s;
	}
	if (s > 32635)
		s = 32635;
	s += 0x84;
	int exp = 7;

	for (int mask = 0x4000; (s & mask) == 0 && exp > 0; exp--, mask >>= 1)
		;
	int mant = (s >> (exp + 3)) & 0x0f;

	return (uint8_t)(~(sign | (exp << 4) | mant));
}

static uint8_t alaw_encode(int16_t pcm)
{
	int sign = 0x80;
	int32_t s = pcm;

	if (s < 0) {
		sign = 0x00;
		s = -s;
	}
	if (s > 32767)
		s = 32767;
	int comp;

	if (s >= 256) {
		int exp = 7;

		for (int mask = 0x4000; (s & mask) == 0 && exp > 1; exp--, mask >>= 1)
			;
		int mant = (s >> (exp + 3)) & 0x0f;

		comp = (exp << 4) | mant;
	} else {
		comp = s >> 4;
	}
	return (uint8_t)((sign | comp) ^ 0x55);
}

static double calc_snr_db(const int16_t *ref, const int16_t *dec, size_t n)
{
	double sig = 0.0, err = 0.0;

	for (size_t i = 0; i < n; i++) {
		double r = (double)ref[i];
		double e = (double)ref[i] - (double)dec[i];

		sig += r * r;
		err += e * e;
	}
	if (err < 1e-6)
		return 120.0;
	return 10.0 * log10(sig / err);
}

static double calc_corr(const int16_t *ref, const int16_t *dec, size_t n)
{
	double xy = 0.0, xx = 0.0, yy = 0.0;

	for (size_t i = 0; i < n; i++) {
		double x = (double)ref[i];
		double y = (double)dec[i];

		xy += x * y;
		xx += x * x;
		yy += y * y;
	}
	return xy / (sqrt(xx * yy) + 1e-12);
}

static void make_sine(int16_t *out, size_t n, double freq_hz, double sr, double amp)
{
	for (size_t i = 0; i < n; i++) {
		double v = sin(2.0 * M_PI * freq_hz * (double)i / sr) * amp;

		out[i] = (int16_t)v;
	}
}

static void test_codecs_and_autodetect(void)
{
	const size_t NS = 240;
	int16_t ref[240];
	int16_t dec[240];
	uint8_t raw[480];

	make_sine(ref, NS, 440.0, 8000.0, 18000.0);

	/* 1. IMA-ADPCM 4-bit */
	struct esbv_ima_state enc_st, dec_st;

	esbv_ima_state_init(&enc_st);
	esbv_ima_state_init(&dec_st);
	for (size_t i = 0; i < NS / 2; i++) {
		uint8_t lo = ima_encode_nibble(&enc_st, ref[i * 2]);
		uint8_t hi = ima_encode_nibble(&enc_st, ref[i * 2 + 1]);

		raw[i] = (uint8_t)(lo | (hi << 4));
	}
	size_t got = esbv_audio_decode_bytes(ESBV_CODEC_IMA_ADPCM, &dec_st, raw, NS / 2, dec, NS);

	assert(got == NS);
	/* Skip initial 16-sample step-size ramp-up from index=0 (step=7) */
	assert(calc_snr_db(ref + 16, dec + 16, NS - 16) > 25.0);
	assert(calc_corr(ref + 16, dec + 16, NS - 16) > 0.99);
	int conf = 0;

	assert(esbv_audio_guess_codec(raw, NS / 2, &conf) == ESBV_CODEC_IMA_ADPCM);
	assert(conf >= 60);

	/* 2. G.711 u-law */
	for (size_t i = 0; i < NS; i++)
		raw[i] = ulaw_encode(ref[i]);
	got = esbv_audio_decode_bytes(ESBV_CODEC_ULAW, NULL, raw, NS, dec, NS);
	assert(got == NS);
	assert(calc_snr_db(ref, dec, NS) > 35.0);
	assert(calc_corr(ref, dec, NS) > 0.999);
	assert(esbv_audio_guess_codec(raw, NS, &conf) == ESBV_CODEC_ULAW);
	assert(conf >= 60);

	/* 3. G.711 A-law */
	for (size_t i = 0; i < NS; i++)
		raw[i] = alaw_encode(ref[i]);
	got = esbv_audio_decode_bytes(ESBV_CODEC_ALAW, NULL, raw, NS, dec, NS);
	assert(got == NS);
	assert(calc_snr_db(ref, dec, NS) > 35.0);
	assert(calc_corr(ref, dec, NS) > 0.999);
	assert(esbv_audio_guess_codec(raw, NS, &conf) == ESBV_CODEC_ALAW);
	assert(conf >= 60);

	/* 4. PCM U8 */
	for (size_t i = 0; i < NS; i++) {
		int v = (ref[i] >> 8) + 128;

		raw[i] = (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v));
	}
	got = esbv_audio_decode_bytes(ESBV_CODEC_PCM_U8, NULL, raw, NS, dec, NS);
	assert(got == NS);
	assert(calc_snr_db(ref, dec, NS) > 38.0);
	assert(esbv_audio_guess_codec(raw, NS, &conf) == ESBV_CODEC_PCM_U8);
	assert(conf >= 60);

	/* 5. PCM S8 */
	for (size_t i = 0; i < NS; i++)
		raw[i] = (uint8_t)(int8_t)(ref[i] >> 8);
	got = esbv_audio_decode_bytes(ESBV_CODEC_PCM_S8, NULL, raw, NS, dec, NS);
	assert(got == NS);
	assert(calc_snr_db(ref, dec, NS) > 38.0);
	assert(esbv_audio_guess_codec(raw, NS, &conf) == ESBV_CODEC_PCM_S8);
	assert(conf >= 60);

	/* 6. PCM S16LE (including odd trailing byte truncation check) */
	for (size_t i = 0; i < NS; i++) {
		uint16_t u = (uint16_t)ref[i];

		raw[i * 2] = (uint8_t)(u & 0xffu);
		raw[i * 2 + 1] = (uint8_t)(u >> 8);
	}
	got = esbv_audio_decode_bytes(ESBV_CODEC_PCM_S16LE, NULL, raw, NS * 2 - 1, dec, NS);
	assert(got == NS - 1);
	assert(calc_snr_db(ref, dec, NS - 1) > 100.0);
	assert(esbv_audio_guess_codec(raw, NS * 2, &conf) == ESBV_CODEC_PCM_S16LE);
	assert(conf >= 60);

	/* Codec parse validation */
	enum esbv_audio_codec parsed = ESBV_CODEC_AUTO;

	assert(esbv_audio_codec_parse("auto", &parsed) == 0 && parsed == ESBV_CODEC_AUTO);
	assert(esbv_audio_codec_parse("ima_adpcm", &parsed) == 0 && parsed == ESBV_CODEC_IMA_ADPCM);
	assert(esbv_audio_codec_parse("ulaw", &parsed) == 0 && parsed == ESBV_CODEC_ULAW);
	assert(esbv_audio_codec_parse("alaw", &parsed) == 0 && parsed == ESBV_CODEC_ALAW);
	assert(esbv_audio_codec_parse("pcm_u8", &parsed) == 0 && parsed == ESBV_CODEC_PCM_U8);
	assert(esbv_audio_codec_parse("pcm_s8", &parsed) == 0 && parsed == ESBV_CODEC_PCM_S8);
	assert(esbv_audio_codec_parse("pcm_s16le", &parsed) == 0 && parsed == ESBV_CODEC_PCM_S16LE);
	assert(esbv_audio_codec_parse("opus_invalid", &parsed) == -1);

	printf("[PASS] group 1: all 6 codecs SNR/corr + auto-detect + parser\n");
}

static void fill_tdm_pkt(struct esbv_packet *p, const char *dev_id, uint8_t seq,
			 const uint8_t body[31], double ts)
{
	memset(p, 0, sizeof(*p));
	snprintf(p->device_id, sizeof(p->device_id), "%s", dev_id);
	p->flags = ESBV_FLAG_VIDEO257 | ESBV_FLAG_ESB | ESBV_FLAG_CRC16 | ESBV_FLAG_HAVE_DBM;
	p->is_esb = 1;
	p->channel = 24;
	p->rssi = -62;
	p->timestamp = ts;
	p->received_at_ms = 1700000000000ll + (int64_t)(ts * 1000.0);
	p->payload_len = 32;
	p->stored_payload_len = 32;
	p->payload[0] = seq;
	memcpy(p->payload + 1, body, 31);
	esbv_decode_payload(p);
}

static void test_tdm_audio_254_wrap_and_video_isolation(void)
{
	struct esbv_audio_mgr *m = esbv_audio_mgr_new(NULL, NULL);

	assert(m != NULL);
	const char *dev = "56:95:a9:a9:cc/38";
	struct esbv_packet pkt;
	uint8_t body[31];

	/* Feed video start + JPEG scan packets: must NOT create audio bytes */
	memset(body, 0x28, sizeof(body));
	body[0] = 0x5a; body[1] = 0x5a; body[2] = 0x5a; body[3] = 0x5a;
	fill_tdm_pkt(&pkt, dev, 1, body, 1.000);
	esbv_audio_mgr_ingest(m, &pkt, 1);

	memset(body, 0x33, sizeof(body));
	body[10] = 0xff; body[11] = 0xd0;
	fill_tdm_pkt(&pkt, dev, 2, body, 1.001);
	esbv_audio_mgr_ingest(m, &pkt, 1);

	int cnt = 0;
	struct esbv_audio_stats *st_list = esbv_audio_mgr_stats(m, &cnt);

	assert(cnt == 0 && st_list == NULL);

	/* Now send A5A5A5A5 audio sync marker at seq=253 + 6 IMA-ADPCM packets wrapping 254 -> 1..5 */
	memset(body, 0, sizeof(body));
	body[0] = 0xa5; body[1] = 0xa5; body[2] = 0xa5; body[3] = 0xa5;
	fill_tdm_pkt(&pkt, dev, 253, body, 1.010);
	esbv_audio_mgr_ingest(m, &pkt, 1);

	const size_t TOTAL_RAW = 6 * 31; /* 186 bytes -> 372 IMA samples */
	int16_t ref[372];
	uint8_t ima_bytes[186];
	struct esbv_ima_state enc;

	esbv_ima_state_init(&enc);
	make_sine(ref, 372, 600.0, 8000.0, 16000.0);
	for (size_t i = 0; i < TOTAL_RAW; i++) {
		uint8_t lo = ima_encode_nibble(&enc, ref[i * 2]);
		uint8_t hi = ima_encode_nibble(&enc, ref[i * 2 + 1]);

		ima_bytes[i] = (uint8_t)(lo | (hi << 4));
	}

	const uint8_t seqs[6] = { 254, 1, 2, 3, 4, 5 };

	for (int k = 0; k < 6; k++) {
		fill_tdm_pkt(&pkt, dev, seqs[k], ima_bytes + (size_t)k * 31, 1.011 + k * 0.001);
		esbv_audio_mgr_ingest(m, &pkt, 1);
	}

	/* Follow with a 5A5A5A5A video start + video data -> must terminate audio burst cleanly */
	memset(body, 0x5a, sizeof(body));
	fill_tdm_pkt(&pkt, dev, 6, body, 1.020);
	esbv_audio_mgr_ingest(m, &pkt, 1);
	memset(body, 0x77, sizeof(body));
	fill_tdm_pkt(&pkt, dev, 7, body, 1.021);
	esbv_audio_mgr_ingest(m, &pkt, 1);

	struct esbv_audio_stats st;

	assert(esbv_audio_mgr_stream_stats(m, dev, &st) == 1);
	assert(strcmp(st.source_kind, "tdm_audio") == 0);
	assert(st.audio_packets == 7); /* 1 sync + 6 payload */
	assert(st.audio_bytes == TOTAL_RAW);
	assert(st.len_hist[31] == 6);
	assert(st.codec_guess == ESBV_CODEC_IMA_ADPCM);
	assert(st.rms_level > 0.2);

	int16_t dec[512];
	size_t ns = 0;
	uint64_t next_seq = 0;
	enum esbv_audio_codec resolved = ESBV_CODEC_AUTO;
	int sr = 0;
	double rms = 0.0;

	assert(esbv_audio_mgr_read_pcm(m, dev, ESBV_CODEC_AUTO, -1, 0, NULL,
				       dec, 512, &ns, &next_seq, &resolved, &sr, &rms) == 1);
	assert(resolved == ESBV_CODEC_IMA_ADPCM);
	assert(ns == 372);
	assert(next_seq == 6);
	assert(calc_snr_db(ref + 16, dec + 16, 372 - 16) > 25.0);
	assert(calc_corr(ref + 16, dec + 16, 372 - 16) > 0.99);

	/* Delta read at since=next_seq returns 0 new samples */
	size_t ns2 = 99;

	assert(esbv_audio_mgr_read_pcm(m, dev, ESBV_CODEC_AUTO, -1, next_seq, NULL,
				       dec, 512, &ns2, &next_seq, NULL, NULL, NULL) == 1);
	assert(ns2 == 0);

	esbv_audio_mgr_free(m);
	printf("[PASS] group 2: TDM A5A5A5A5 + 254->1 wrap + JPEG isolation\n");
}

static void test_standalone_gfsk_seq_hdr_and_hid_filter(void)
{
	struct esbv_audio_mgr *m = esbv_audio_mgr_new(NULL, NULL);

	assert(m != NULL);
	const char *dev = "aa:bb:cc:dd:ee";
	const char *hid_dev = "4a:57:9f:ff:08";

	/* Feed HID keepalive -> must be ignored */
	struct esbv_packet hid;

	memset(&hid, 0, sizeof(hid));
	snprintf(hid.device_id, sizeof(hid.device_id), "%s", hid_dev);
	hid.is_esb = 1;
	hid.no_ack = 0;
	hid.payload_len = 5;
	hid.stored_payload_len = 5;
	hid.payload[0] = 0x00;
	hid.payload[1] = 0x40;
	esbv_decode_payload(&hid);
	esbv_audio_mgr_ingest(m, &hid, 0);

	/* Feed 10 standalone 32B ESB audio packets: [seq_byte] + 31B u-law sine */
	int16_t ref[310];

	make_sine(ref, 310, 500.0, 8000.0, 17000.0);
	for (int k = 0; k < 10; k++) {
		struct esbv_packet p;

		memset(&p, 0, sizeof(p));
		snprintf(p.device_id, sizeof(p.device_id), "%s", dev);
		p.is_esb = 1;
		p.no_ack = 1;
		p.flags = ESBV_FLAG_ESB | ESBV_FLAG_NO_ACK | ESBV_FLAG_CRC16;
		p.channel = 40;
		p.rssi = -55;
		p.timestamp = 2.0 + k * 0.004;
		p.received_at_ms = 1700000002000ll + k * 4;
		p.payload_len = 32;
		p.stored_payload_len = 32;
		p.payload[0] = (uint8_t)(10 + k);
		for (int j = 0; j < 31; j++)
			p.payload[1 + j] = ulaw_encode(ref[k * 31 + j]);
		esbv_decode_payload(&p);
		esbv_audio_mgr_ingest(m, &p, 0);
	}

	int cnt = 0;
	struct esbv_audio_stats *list = esbv_audio_mgr_stats(m, &cnt);

	assert(cnt == 1);
	assert(strcmp(list[0].id, dev) == 0);
	assert(strcmp(list[0].source_kind, "esb_audio") == 0);
	assert(list[0].seq_header_detected == 1);
	assert(list[0].codec_guess == ESBV_CODEC_ULAW);
	free(list);

	int16_t dec[512];
	size_t ns = 0;

	assert(esbv_audio_mgr_read_pcm(m, dev, ESBV_CODEC_AUTO, -1, 0, NULL,
				       dec, 512, &ns, NULL, NULL, NULL, NULL) == 1);
	assert(ns == 310);
	assert(calc_snr_db(ref, dec, 310) > 35.0);

	esbv_audio_mgr_free(m);
	printf("[PASS] group 3: standalone 2.4G GFSK ESB audio + 1B seq-hdr auto-strip + HID filter\n");
}

static void test_ring_bounds_eviction_and_malformed(void)
{
	struct esbv_audio_mgr *m = esbv_audio_mgr_new(NULL, NULL);

	assert(m != NULL);

	/* 1. Overflow single stream ring (> ESBV_AUDIO_PKT_RING packets) */
	for (uint32_t k = 0; k < ESBV_AUDIO_PKT_RING + 120; k++) {
		struct esbv_packet p;

		memset(&p, 0, sizeof(p));
		snprintf(p.device_id, sizeof(p.device_id), "11:22:33:44:55");
		p.is_esb = 1;
		p.no_ack = 1;
		p.flags = ESBV_FLAG_ESB | ESBV_FLAG_NO_ACK;
		p.payload_len = 24;
		p.stored_payload_len = 24;
		p.timestamp = 3.0 + (double)k * 0.001;
		p.received_at_ms = 1700000003000ll + (int64_t)k;
		for (int j = 0; j < 24; j++)
			p.payload[j] = (uint8_t)((k + (uint32_t)j) & 0xffu);
		esbv_decode_payload(&p);
		esbv_audio_mgr_ingest(m, &p, 0);
	}
	struct esbv_audio_stats st;

	assert(esbv_audio_mgr_stream_stats(m, "11:22:33:44:55", &st) == 1);
	assert(st.ring_packets == ESBV_AUDIO_PKT_RING);
	assert(st.ring_bytes == ESBV_AUDIO_PKT_RING * 24u);
	assert(st.raw_seq == ESBV_AUDIO_PKT_RING + 120u);

	/* 2. Stream table eviction (> ESBV_AUDIO_MAX_STREAMS) */
	for (int s = 0; s < ESBV_AUDIO_MAX_STREAMS + 8; s++) {
		struct esbv_packet p;

		memset(&p, 0, sizeof(p));
		snprintf(p.device_id, sizeof(p.device_id), "00:11:22:33:%02x", s);
		p.is_esb = 1;
		p.no_ack = 1;
		p.flags = ESBV_FLAG_ESB | ESBV_FLAG_NO_ACK;
		p.payload_len = 16;
		p.stored_payload_len = 16;
		p.received_at_ms = 1700000010000ll + s * 100;
		memset(p.payload, (uint8_t)(0x20 + s), 16);
		esbv_decode_payload(&p);
		esbv_audio_mgr_ingest(m, &p, 0);
	}
	int cnt = 0;
	struct esbv_audio_stats *list = esbv_audio_mgr_stats(m, &cnt);

	assert(cnt == ESBV_AUDIO_MAX_STREAMS);
	free(list);

	/* 3. Malformed / truncated / NULL safety + WAV header check */
	esbv_audio_mgr_ingest(NULL, NULL, 0);
	esbv_audio_mgr_ingest(m, NULL, 0);
	struct esbv_packet bad;

	memset(&bad, 0, sizeof(bad));
	esbv_audio_mgr_ingest(m, &bad, 0);
	snprintf(bad.device_id, sizeof(bad.device_id), "de:ad:be:ef:00");
	bad.stored_payload_len = 1;
	bad.payload_len = 1;
	esbv_audio_mgr_ingest(m, &bad, 0);

	int16_t pcm[4];
	size_t ns = 99;

	assert(esbv_audio_mgr_read_pcm(m, "missing", ESBV_CODEC_AUTO, 0, 0, NULL,
				       pcm, 4, &ns, NULL, NULL, NULL, NULL) == 0);
	assert(esbv_audio_decode_bytes(ESBV_CODEC_IMA_ADPCM, NULL, NULL, 0, pcm, 4) == 0);

	uint8_t wav[44];

	esbv_audio_write_wav_hdr(wav, 8000, 1600);
	assert(memcmp(wav, "RIFF", 4) == 0);
	assert(memcmp(wav + 8, "WAVEfmt ", 8) == 0);
	assert(memcmp(wav + 36, "data", 4) == 0);
	uint32_t data_sz = (uint32_t)wav[40] | ((uint32_t)wav[41] << 8) |
			   ((uint32_t)wav[42] << 16) | ((uint32_t)wav[43] << 24);
	assert(data_sz == 1600u);

	esbv_audio_mgr_reset(m);
	assert(esbv_audio_mgr_stats(m, &cnt) == NULL && cnt == 0);
	esbv_audio_mgr_free(m);
	printf("[PASS] group 4: ring bounds, LRU eviction, malformed inputs & WAV header\n");
}

int main(void)
{
	test_codecs_and_autodetect();
	test_tdm_audio_254_wrap_and_video_isolation();
	test_standalone_gfsk_seq_hdr_and_hid_filter();
	test_ring_bounds_eviction_and_malformed();
	printf("4/4 audio test groups passed\n");
	return 0;
}
