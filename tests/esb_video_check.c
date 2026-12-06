// SPDX-License-Identifier: MIT
/*
 * Comprehensive C11 unit tests for w1700k-esb-videod core modules:
 *   esbv_pcap.c, esbv_classifier.c, esbv_jpeg.c, esbv_video.c
 */
#define _GNU_SOURCE
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esbv.h"

const unsigned char esbv_web_index_html[] = "<html>test</html>";
const size_t esbv_web_index_html_len = sizeof(esbv_web_index_html) - 1;

static int g_passed = 0;

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		exit(1); \
	} \
} while (0)

static size_t hex_decode(const char *hex, uint8_t *out, size_t cap)
{
	size_t n = strlen(hex);

	CHECK((n % 2) == 0 && n / 2 <= cap);
	for (size_t i = 0; i < n / 2; i++) {
		unsigned int v = 0;

		CHECK(sscanf(hex + i * 2, "%2x", &v) == 1);
		out[i] = (uint8_t)v;
	}
	return n / 2;
}

static void parse_hex_frame(const char *hex, int64_t recv_ms, struct esbv_packet *out)
{
	uint8_t buf[256];
	size_t n = hex_decode(hex, buf, sizeof(buf));

	CHECK(esbv_parse_esb_frame(buf, n, out) == 0);
	out->received_at_ms = recv_ms;
}

/* Build a valid 30-MCU high-detail Annex K row (~1020 bytes -> ~33 pkts/row) */
static size_t build_high_detail_row(int ac_count, uint8_t *out, size_t cap)
{
	size_t len = 0;

	for (int m = 0; m < 30; m++) {
		uint64_t bits = 0;
		int nbits = 0;

#define EMIT(V, N) do { \
	bits = (bits << (N)) | (uint64_t)(V); \
	nbits += (N); \
	while (nbits >= 8) { \
		nbits -= 8; \
		uint8_t b = (uint8_t)((bits >> nbits) & 0xffu); \
		CHECK(len + 2 <= cap); \
		out[len++] = b; \
		if (b == 0xff) \
			out[len++] = 0x00; \
	} \
} while (0)

		for (int y = 0; y < 4; y++) {
			EMIT(0x0, 2); /* Y DC diff = 0 */
			for (int ac = 0; ac < ac_count; ac++)
				EMIT(0x1, 3); /* Y AC sym 0x01 (00) + val=1 (1) */
			EMIT(0xa, 4); /* Y AC EOB (1010) */
		}
		for (int c = 0; c < 2; c++) {
			EMIT(0x0, 2); /* C DC diff = 0 */
			EMIT(0x0, 2); /* C AC EOB (00) */
		}
#undef EMIT
	}
	return len;
}

/* Parse SOF0 width/height from a generated JPEG */
static int jpeg_get_sof0_dims(const uint8_t *jpg, size_t len, int *w, int *h)
{
	if (!jpg || len < 20 || jpg[0] != 0xFF || jpg[1] != 0xD8)
		return 0;
	if (jpg[len - 2] != 0xFF || jpg[len - 1] != 0xD9)
		return 0;
	size_t i = 2;

	while (i + 4 <= len) {
		if (jpg[i] != 0xFF)
			return 0;
		while (i < len && jpg[i] == 0xFF)
			i++;
		if (i >= len)
			return 0;
		uint8_t marker = jpg[i++];

		if (marker == 0xD9 || marker == 0xDA)
			break;
		if (i + 2 > len)
			return 0;
		size_t seg_len = ((size_t)jpg[i] << 8) | jpg[i + 1];

		if (seg_len < 2 || i + seg_len > len)
			return 0;
		if (marker == 0xC0 && seg_len >= 9) {
			*h = ((int)jpg[i + 3] << 8) | jpg[i + 4];
			*w = ((int)jpg[i + 5] << 8) | jpg[i + 6];
			return 1;
		}
		i += seg_len;
	}
	return 0;
}

static void test_pcap_headers_and_real_frames(void)
{
	/* LE micro, BE micro, LE nano, BE nano, and invalid magic */
	uint8_t gh_le[24] = {
		0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00,
		0, 0, 0, 0, 0, 0, 0, 0,
		0xff, 0xff, 0x00, 0x00, 0x93, 0x00, 0x00, 0x00,
	};
	struct esbv_pcap_global_hdr gh;

	CHECK(esbv_pcap_parse_global_hdr(gh_le, &gh) == 0);
	CHECK(!gh.big_endian && !gh.nanosec && gh.version_major == 2 &&
	      gh.version_minor == 4 && gh.linktype == ESBV_LINKTYPE_USER0);

	uint8_t gh_be_nano[24] = {
		0xa1, 0xb2, 0x3c, 0x4d, 0x00, 0x02, 0x00, 0x04,
		0, 0, 0, 0, 0, 0, 0, 0,
		0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x93,
	};
	CHECK(esbv_pcap_parse_global_hdr(gh_be_nano, &gh) == 0);
	CHECK(gh.big_endian && gh.nanosec && gh.linktype == ESBV_LINKTYPE_USER0);

	uint8_t gh_bad[24] = { 0xde, 0xad, 0xbe, 0xef };

	CHECK(esbv_pcap_parse_global_hdr(gh_bad, &gh) != 0);

	/* Reject frames shorter than 18 bytes */
	struct esbv_packet p;

	CHECK(esbv_parse_esb_frame(gh_bad, 17, &p) != 0);

	/* Real captured ShockBurst 32B video packet (flags=0x11) */
	parse_hex_frame("0117051100b8a1025eaf20005695a9a9cf00d3a00231e590213f31e011d6a7e132103339ea4fad3e08ca032370474cf527da",
			1000, &p);
	CHECK(p.channel == 23 && p.freq_mhz == 2423 && strcmp(p.address, "56:95:a9:a9:cf") == 0);
	CHECK(!p.is_esb && p.payload_len == 32 && p.rssi == -72 && p.noise == -95 && p.snr == 23);
	CHECK(p.rate_2mbps && p.crc_len == 2 && p.crc_ok);
	CHECK(strcmp(p.decoded.kind, "video_burst") == 0 && p.decoded.has_seq && p.decoded.seq == 0xa7);

	/* Real captured FHSS 31B ESB NO_ACK sync packet (flags=0x1b) */
	parse_hex_frame("0136051b03b3a10238791f005695a9a9cf000fa5a51400ebff0599c2010103800909002351e6251900391109000000340c",
			1001, &p);
	CHECK(p.channel == 54 && p.is_esb && p.no_ack && p.payload_len == 31 && p.pid == 3);
	CHECK(strcmp(p.decoded.kind, "fhss_sync") == 0 && strcmp(p.decoded.dir_type, "0x1400") == 0);
	CHECK(p.decoded.has_seq && p.decoded.seq == 0x99 && p.decoded.has_ack && p.decoded.ack == 0xc2);

	/* Real captured Logitech Unifying 5B keepalive (flags=0x13) */
	parse_hex_frame("014f051303c9a10260aa05004a579fff0800004000219f", 1002, &p);
	CHECK(p.channel == 79 && p.is_esb && !p.no_ack && strcmp(p.address, "4a:57:9f:ff:08") == 0);
	CHECK(strcmp(p.decoded.kind, "hid_keepalive") == 0);

	/* 1M CRC-8 with addr_len=6 clamped to 5 */
	parse_hex_frame("0128061201c0a10100420200112233445501abcd", 1003, &p);
	CHECK(!p.rate_2mbps && p.crc_len == 1 && p.crc_ok && p.addr_len == 5);
	CHECK(strcmp(p.address, "11:22:33:44:55") == 0);

	/* Native 257-bit flags=0x33 video start */
	parse_hex_frame("0134053300baa102123420005695a9a9cd00015a5a5a5aed1200fff0c3f2b14e029a29e2801453c530548b400e14a29053c0",
			1004, &p);
	CHECK(strcmp(p.mode, "ESB Video 257b") == 0 && strcmp(p.decoded.kind, "video_start") == 0);
	CHECK(p.decoded.has_seq && p.decoded.seq == 0x01);

	g_passed++;
}

static void test_classifier_separation_and_ghosts(void)
{
	struct esbv_tracker *tr = esbv_tracker_new(esbv_classifier_default_cfg());

	CHECK(tr != NULL);
	int64_t base = esbv_now_utc_ms();

	const char *vtx[4] = {
		"010a051b03b6a10228951f005695a9a9cf000fa5a51400ebff056a9e01fe0380090900ef54162a1900391109000000340c",
		"0117051b03b6a10283891f005695a9a9cc001e5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
		"012c051b03d3a102e6421f005695a9a9cd000fa5a55400abff059f6a0100072d0300aaaaaaaaaaaaaaaaaaaaaa56555555",
		"013a051b03d3a1024d5e1f005695a9a9ce002d555555555555555555555555555515000000090023bba33e000000000000",
	};
	for (int i = 0; i < 20; i++) {
		struct esbv_packet p;

		parse_hex_frame(vtx[i % 4], base + i * 2, &p);
		esbv_tracker_ingest(tr, &p);
	}

	const char *hid[3] = {
		"014f051303c9a10260aa05004a579fff0800004000219f",
		"014f051303caa10259f800004a579fff0800",
		"014f051301c8a10212340a004a579fff080000c20000ffffff000041",
	};
	for (int i = 0; i < 21; i++) {
		struct esbv_packet p;

		parse_hex_frame(hid[i % 3], base + i * 5, &p);
		CHECK(!esbv_tracker_ingest(tr, &p));
	}

	struct esbv_packet noise;

	parse_hex_frame("0143041300baa102a3cd1700700fad460000982aab4ad4d4e6d148483834015a4c7f08e94d04fd2ace",
			base, &noise);
	CHECK(!esbv_tracker_ingest(tr, &noise));

	struct esbv_stats_snapshot st;
	int cnt = 0;
	struct esbv_device_summary *devs = esbv_tracker_snapshot(tr, 0, &st, &cnt);

	CHECK(st.video_tx_devices == 1);
	CHECK(st.filtered_hid_devices == 1);
	CHECK(st.filtered_noise_devices == 1);
	CHECK(cnt == 1);
	CHECK(strcmp(devs[0].display_addr, "56:95:a9:a9:cc..cf") == 0);
	CHECK(devs[0].confidence >= 80);
	CHECK(devs[0].peer_count == 2);
	free(devs);

	/* Preamble-shift ghost suppression + second real TX */
	esbv_tracker_reset(tr);
	for (int i = 0; i < 600; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01;
		raw[1] = (uint8_t)(44 + (i % 5));
		raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_ESB | ESBV_FLAG_HAVE_DBM | ESBV_FLAG_VIDEO257;
		raw[5] = 0xbf;
		raw[6] = 0xa1;
		raw[7] = 2;
		raw[10] = 32;
		raw[12] = 0x56; raw[13] = 0x95; raw[14] = 0xa9; raw[15] = 0xa9;
		raw[16] = (uint8_t)(0xcc + (i & 3));
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.received_at_ms = base + (i / 5);
		esbv_tracker_ingest(tr, &p);
	}

	const uint8_t ghosts[5][6] = {
		{ 5, 0xab, 0x4a, 0x54, 0xd4, 0xe6 },
		{ 5, 0xab, 0x4a, 0x54, 0xd4, 0xe7 },
		{ 5, 0xab, 0x4a, 0xd4, 0xd4, 0xe6 },
		{ 5, 0x55, 0xa5, 0x6a, 0x6a, 0x73 },
		{ 3, 0x55, 0xa5, 0x6a, 0x00, 0x00 },
	};
	for (int g = 0; g < 5; g++) {
		for (int i = 0; i < 8; i++) {
			uint8_t raw[50] = { 0 };

			raw[0] = 0x01;
			raw[1] = (uint8_t)(44 + i);
			raw[2] = ghosts[g][0];
			raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_HAVE_DBM;
			raw[5] = 0xbf; raw[6] = 0xa1; raw[7] = 2; raw[10] = 32;
			memcpy(raw + 12, ghosts[g] + 1, ghosts[g][0]);
			struct esbv_packet p;

			CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
			p.received_at_ms = base + i * 10;
			CHECK(!esbv_tracker_ingest(tr, &p));
		}
	}

	/* Sparse 1 pkt/s unrelated device must not match video_tx */
	for (int i = 0; i < 5; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01; raw[1] = (uint8_t)(10 + i); raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_HAVE_DBM;
		raw[5] = 0xbf; raw[6] = 0xa1; raw[7] = 2; raw[10] = 32;
		raw[12] = 0x12; raw[13] = 0x34; raw[14] = 0x56; raw[15] = 0x78; raw[16] = 0x90;
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.received_at_ms = base + (int64_t)i * 2000;
		CHECK(!esbv_tracker_ingest(tr, &p));
	}

	/* Legitimate second camera at high rate must match */
	for (int i = 0; i < 30; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01; raw[1] = (uint8_t)(20 + (i % 4)); raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_ESB | ESBV_FLAG_HAVE_DBM | ESBV_FLAG_VIDEO257;
		raw[5] = 0xbf; raw[6] = 0xa1; raw[7] = 2; raw[10] = 32;
		raw[12] = 0xc8; raw[13] = 0x21; raw[14] = 0x7a; raw[15] = 0x44;
		raw[16] = (uint8_t)(0x10 + (i & 3));
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.received_at_ms = base + i * 2;
		esbv_tracker_ingest(tr, &p);
	}

	devs = esbv_tracker_snapshot(tr, 0, &st, &cnt);
	CHECK(st.video_tx_devices == 2 && cnt == 2);
	free(devs);
	esbv_tracker_free(tr);
	g_passed++;
}

static void test_jpeg_mcu_splice_black_and_transcode(void)
{
	/* 30 neutral 4:2:0 MCUs */
	uint8_t neutral[120];

	for (int i = 0; i < 30; i++) {
		neutral[i * 4 + 0] = 0x28;
		neutral[i * 4 + 1] = 0xA2;
		neutral[i * 4 + 2] = 0x8A;
		neutral[i * 4 + 3] = 0x00;
	}
	int mcus = 0, rem = 0, inv = 0;

	esbv_count_clean_mcus_420(neutral, sizeof(neutral), 32, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 30 && rem == 0);

	/* Black row slice generation across quality levels */
	const int qs[] = { 10, 25, 29, 50, 55, 66, 75, 90 };

	for (size_t i = 0; i < sizeof(qs) / sizeof(qs[0]); i++) {
		uint8_t *blk = NULL;
		size_t blen = 0;

		CHECK(esbv_build_black_row_slice(480, qs[i], &blk, &blen));
		CHECK(esbv_validate_jpeg_scan(blk, blen));
		esbv_count_clean_mcus_420(blk, blen, 32, &mcus, &rem, &inv);
		CHECK(!inv && mcus == 30 && rem <= 7);
		free(blk);
	}

	/* Splice two distinct 30-MCU slices at splitMCU=12 */
	uint8_t row_a[2048], row_b[2048];
	size_t len_a = build_high_detail_row(12, row_a, sizeof(row_a));
	size_t len_b = build_high_detail_row(4, row_b, sizeof(row_b));
	uint8_t *spliced = NULL;
	size_t slen = 0;

	CHECK(esbv_splice_mcus_420(row_a, len_a, row_b, len_b, 12, 30, &spliced, &slen));
	esbv_count_clean_mcus_420(spliced, slen, 32, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 30 && rem <= 7);
	CHECK(esbv_validate_jpeg_scan(spliced, slen));
	free(spliced);

	/* Transcode Q=25 -> Q=66 and width resize 30 -> 40 and 30 -> 20 */
	uint8_t *tc1 = NULL, *tc2 = NULL, *tc3 = NULL;
	size_t tc1_len = 0, tc2_len = 0, tc3_len = 0;

	CHECK(esbv_transcode_slice_420(row_a, len_a, 30, 25, 30, 66, &tc1, &tc1_len));
	esbv_count_clean_mcus_420(tc1, tc1_len, 32, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 30 && rem <= 7);

	CHECK(esbv_transcode_slice_420(row_a, len_a, 30, 55, 40, 75, &tc2, &tc2_len));
	esbv_count_clean_mcus_420(tc2, tc2_len, 42, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 40 && rem <= 7);

	CHECK(esbv_transcode_slice_420(row_a, len_a, 30, 55, 20, 45, &tc3, &tc3_len));
	esbv_count_clean_mcus_420(tc3, tc3_len, 22, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 20 && rem <= 7);

	free(tc1);
	free(tc2);
	free(tc3);

	/* Mid-MCU truncated slice transcode must never leave half-emitted MCU blocks */
	int trunc_ok = 0;

	for (size_t tlen = 1; tlen < len_a; tlen++) {
		uint8_t *tct = NULL;
		size_t tct_len = 0;

		if (esbv_transcode_slice_420(row_a, tlen, 30, 55, 30, 66, &tct, &tct_len)) {
			CHECK(esbv_validate_jpeg_scan(tct, tct_len));
			esbv_count_clean_mcus_420(tct, tct_len, 32, &mcus, &rem, &inv);
			CHECK(!inv && mcus == 30 && rem <= 7);
			free(tct);
			trunc_ok++;
		}
	}
	CHECK(trunc_ok > 10);

	/* Header builder + scan extraction round-trip */
	uint8_t hdr[700];
	size_t hlen = esbv_build_jpeg_header(480, 272, 30, 55, hdr, sizeof(hdr));

	CHECK(hlen > 500 && hlen < 680);
	uint8_t full[1024];

	memcpy(full, hdr, hlen);
	memcpy(full + hlen, neutral, sizeof(neutral));
	full[hlen + sizeof(neutral)] = 0xFF;
	full[hlen + sizeof(neutral) + 1] = 0xD9;
	const uint8_t *scan = NULL;
	size_t scan_len = 0;

	CHECK(esbv_extract_jpeg_scan_data(full, hlen + sizeof(neutral) + 2, &scan, &scan_len));
	CHECK(scan_len == sizeof(neutral) && memcmp(scan, neutral, sizeof(neutral)) == 0);
	int w = 0, h = 0;

	CHECK(jpeg_get_sof0_dims(full, hlen + sizeof(neutral) + 2, &w, &h));
	CHECK(w == 480 && h == 272);

	g_passed++;
}

static void test_dual_anchor_row_assignment(void)
{
	/* Backward EOI anchoring when 5a5a5a5a dropped */
	struct esbv_rst_seg back[3] = {
		{ .unw_pkt = 10, .end_pkt = 45, .rst_mod = 5, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 45, .end_pkt = 80, .rst_mod = 6, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 80, .end_pkt = 115, .rst_mod = 7, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
	};
	int rows[8];

	esbv_assign_rows_dual_anchor(back, 3, 0, 1, 17, rows);
	CHECK(rows[0] == 14 && rows[1] == 15 && rows[2] == 16);

	/* Bidirectional uneven rows + mid-frame blackout */
	struct esbv_rst_seg bidir[8] = {
		{ .unw_pkt = 0, .end_pkt = 5, .rst_mod = -1, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 5, .end_pkt = 10, .rst_mod = 0, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 10, .end_pkt = 15, .rst_mod = 1, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 15, .end_pkt = 200, .rst_mod = 2, .clean = 0, .terminated = 1, .max_lost_rsts = 12 },
		{ .unw_pkt = 200, .end_pkt = 235, .rst_mod = 4, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 235, .end_pkt = 270, .rst_mod = 5, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 270, .end_pkt = 305, .rst_mod = 6, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
		{ .unw_pkt = 305, .end_pkt = 340, .rst_mod = 7, .clean = 1, .terminated = 1, .max_lost_rsts = 0 },
	};
	esbv_assign_rows_dual_anchor(bidir, 8, 1, 1, 17, rows);
	int want_bi[8] = { 0, 1, 2, 3, 13, 14, 15, 16 };

	for (int i = 0; i < 8; i++)
		CHECK(rows[i] == want_bi[i]);

	/* Forward-only ambiguous blackout must return -1 for post-blackout rows */
	esbv_assign_rows_dual_anchor(bidir, 8, 1, 0, 17, rows);
	int want_fwd[8] = { 0, 1, 2, 3, -1, -1, -1, -1 };

	for (int i = 0; i < 8; i++)
		CHECK(rows[i] == want_fwd[i]);

	g_passed++;
}

static void test_video_reorder_high_detail_tdm_wrap_and_lazy(void)
{
	/* 1. Timestamp reorder eliminates interleaved loss */
	struct esbv_video_mgr *mgr = esbv_video_mgr_new(esbv_video_default_params(), NULL, NULL);
	uint8_t base_raw[50];

	hex_decode("0134053300baa102123420005695a9a9cd0000112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		   base_raw, sizeof(base_raw));
	const int order[12] = { 10, 16, 11, 17, 12, 18, 13, 19, 14, 20, 15, 21 };
	int64_t now = esbv_now_utc_ms();

	for (int i = 0; i < 12; i++) {
		uint8_t raw[50];

		memcpy(raw, base_raw, 50);
		raw[18] = (uint8_t)order[i];
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, 50, &p) == 0);
		snprintf(p.device_id, sizeof(p.device_id), "56:95:a9:a9:cc/38");
		p.timestamp = 100.0 + (double)order[i] * 0.000161;
		p.received_at_ms = now;
		esbv_video_mgr_ingest(mgr, &p);
	}
	esbv_video_mgr_flush_all(mgr);
	int vcnt = 0;
	struct esbv_video_stats *vstats = esbv_video_mgr_stats(mgr, &vcnt);

	CHECK(vcnt == 1 && vstats[0].packet_loss_pct == 0.0);
	free(vstats);
	esbv_video_mgr_free(mgr);

	/* 2. High-detail >400-pkt frame + 254->1 TDM wrap + dynamic DQT change + idle lazy materialize */
	struct esbv_video_stream *st = esbv_video_stream_new("56:95:a9:a9:cc/38",
							     esbv_video_default_params(), NULL, NULL);
	uint8_t single_row[2048];
	size_t row_len = build_high_detail_row(14, single_row, sizeof(single_row));
	int mcus = 0, rem = 0, inv = 0;

	esbv_count_clean_mcus_420(single_row, row_len, 32, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 30 && rem == 0);

	uint8_t *scan = malloc(32768);

	CHECK(scan != NULL);
	size_t scan_len = 0;
	const uint8_t start_hdr[10] = { 0x5a, 0x5a, 0x5a, 0x5a, 0x76, 0x89, 0x01, 0xfe, 0xf0, 0xc3 };

	memcpy(scan + scan_len, start_hdr, 10);
	scan_len += 10;
	for (int r = 0; r < 17; r++) {
		if (r > 0) {
			scan[scan_len++] = 0xFF;
			scan[scan_len++] = (uint8_t)(0xD0 + ((r - 1) % 8));
		}
		CHECK(scan_len + row_len + 4 <= 32768);
		memcpy(scan + scan_len, single_row, row_len);
		scan_len += row_len;
	}
	scan[scan_len++] = 0xFF;
	scan[scan_len++] = 0xD9;

	int total_pkts = (int)((scan_len + 30) / 31);

	CHECK(total_pkts > 350);

	const uint8_t base_hdr[18] = {
		0x01, 0x34, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02, 0x12, 0x34,
		0x20, 0x00, 0x56, 0x95, 0xa9, 0xa9, 0xcd, 0x00,
	};
	double ts = 100.0;
	int seq = 10;

	for (int i = 0; i < total_pkts; i++) {
		uint8_t raw[50] = { 0 };
		size_t off = (size_t)i * 31;
		size_t ncopy = (scan_len - off) < 31 ? (scan_len - off) : 31;

		memcpy(raw, base_hdr, 18);
		raw[18] = (uint8_t)seq;
		memcpy(raw + 19, scan + off, ncopy);

		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, 50, &p) == 0);
		snprintf(p.device_id, sizeof(p.device_id), "56:95:a9:a9:cc/38");
		p.timestamp = ts;
		p.received_at_ms = now;
		esbv_video_stream_ingest(st, &p);

		if (seq == 254) {
			seq = 1;
			ts += 0.0091;
		} else {
			seq++;
			ts += 0.000161;
		}
	}
	esbv_video_stream_flush(st);

	struct esbv_video_stats s;

	esbv_video_stream_stats(st, &s);
	CHECK(s.frames_decoded == 1 && s.last_slices == 17 && s.packet_loss_pct == 0.0);
	CHECK(s.quality_byte == 0xc3);

	/* Lazy materialization on sub_add / latest_frame */
	esbv_video_stream_sub_add(st);
	uint8_t *jpg = NULL;
	size_t jlen = 0;
	uint64_t jseq = 0;

	CHECK(esbv_video_stream_latest_frame(st, NULL, &jpg, &jlen, &jseq));
	CHECK(jlen > 1000 && jseq == 1);
	int w = 0, h = 0;

	CHECK(jpeg_get_sof0_dims(jpg, jlen, &w, &h) && w == 480 && h == 272);
	free(jpg);

	/* Custom geometry/quality rendering (640x480 Q=75) */
	struct esbv_video_params vp = { .width = 640, .height = 480, .dri = 40, .quality = 75 };

	CHECK(esbv_video_stream_latest_frame(st, &vp, &jpg, &jlen, &jseq));
	CHECK(jpeg_get_sof0_dims(jpg, jlen, &w, &h) && w == 640 && h == 480);
	free(jpg);

	esbv_video_stream_sub_del(st);
	esbv_video_stream_free(st);
	free(scan);
	g_passed++;
}

static void test_json_escaping_and_formatting(void)
{
	struct esbv_sbuf b;

	esbv_sbuf_init(&b, 16);
	esbv_sbuf_json_str(&b, "a\"b\\c\n\r\t\x01z");
	CHECK(!b.oom && strcmp(b.data, "\"a\\\"b\\\\c\\n\\r\\t\\u0001z\"") == 0);
	esbv_sbuf_free(&b);

	struct esbv_unit_status us;

	memset(&us, 0, sizeof(us));
	snprintf(us.state, sizeof(us.state), "running");
	snprintf(us.source, sizeof(us.source), "unix:///tmp/esb.sock");
	snprintf(us.source_mode, sizeof(us.source_mode), "unix");
	us.source_connected = 1;
	us.video_tx_devices = 1;
	us.matched_packets = 42;
	us.frames_decoded = 7;
	us.fps = 14.5;

	esbv_sbuf_init(&b, 64);
	esbv_unit_status_to_json(&b, &us);
	CHECK(!b.oom);
	CHECK(strstr(b.data, "\"state\":\"running\"") != NULL);
	CHECK(strstr(b.data, "\"source_mode\":\"unix\"") != NULL);
	CHECK(strstr(b.data, "\"frames_decoded\":7") != NULL);
	CHECK(strstr(b.data, "\"fps\":14.5") != NULL);
	esbv_sbuf_free(&b);
	g_passed++;
}

static size_t build_test_jpeg_scan(int ac_runs, uint8_t *scan, size_t cap)
{
	uint8_t single_row[2048];
	size_t row_len = build_high_detail_row(ac_runs, single_row, sizeof(single_row));
	int mcus = 0, rem = 0, inv = 0;

	esbv_count_clean_mcus_420(single_row, row_len, 32, &mcus, &rem, &inv);
	CHECK(!inv && mcus == 30 && rem == 0);

	size_t scan_len = 0;
	const uint8_t start_hdr[10] = { 0x5a, 0x5a, 0x5a, 0x5a, 0x76, 0x89, 0x01, 0xfe, 0xf0, 0xc3 };

	CHECK(cap >= 16);
	memcpy(scan, start_hdr, 10);
	scan_len = 10;
	for (int r = 0; r < 17; r++) {
		if (r > 0) {
			CHECK(scan_len + 2 <= cap);
			scan[scan_len++] = 0xFF;
			scan[scan_len++] = (uint8_t)(0xD0 + ((r - 1) % 8));
		}
		CHECK(scan_len + row_len + 4 <= cap);
		memcpy(scan + scan_len, single_row, row_len);
		scan_len += row_len;
	}
	scan[scan_len++] = 0xFF;
	scan[scan_len++] = 0xD9;
	return scan_len;
}

static void make_video_esb_pkt(struct esbv_packet *out, uint8_t seq,
			       const uint8_t data[31], size_t ncopy,
			       double ts, int64_t now_ms)
{
	const uint8_t base_hdr[18] = {
		0x01, 0x34, 0x05, 0x33, 0x00, 0xba, 0xa1, 0x02, 0x12, 0x34,
		0x20, 0x00, 0x56, 0x95, 0xa9, 0xa9, 0xcd, 0x00,
	};
	uint8_t raw[50] = { 0 };

	memcpy(raw, base_hdr, 18);
	raw[18] = seq;
	if (ncopy > 31)
		ncopy = 31;
	memcpy(raw + 19, data, ncopy);
	CHECK(esbv_parse_esb_frame(raw, 50, out) == 0);
	snprintf(out->device_id, sizeof(out->device_id), "56:95:a9:a9:cc/38");
	out->timestamp = ts;
	out->received_at_ms = now_ms;
}

static uint8_t wire_seq_for_idx(uint8_t start_seq, int idx)
{
	return (uint8_t)(1 + (((int)(start_seq - 1) + idx) % 254));
}

struct arq_notify_log {
	int count;
	uint64_t seqs[8];
};

static void arq_test_on_frame(void *ctx, const char *dev_id, uint64_t seq)
{
	struct arq_notify_log *log = ctx;

	(void)dev_id;
	if (log && log->count < 8)
		log->seqs[log->count++] = seq;
}

static void test_selective_arq_harvester(void)
{
	int64_t now = esbv_now_utc_ms();
	uint8_t *scan_short = malloc(32768);
	uint8_t *scan_long = malloc(32768);

	CHECK(scan_short != NULL && scan_long != NULL);

	size_t short_len = build_test_jpeg_scan(2, scan_short, 32768);
	int short_pkts = (int)((short_len + 30) / 31);

	CHECK(short_pkts >= 60 && short_pkts < 240);

	size_t long_len = build_test_jpeg_scan(14, scan_long, 32768);
	int long_pkts = (int)((long_len + 30) / 31);

	CHECK(long_pkts > 350);

	/* 7A. Post-EOI Selective ARQ gap-fill + MJPEG rev push + duplicate & post-window rejection */
	{
		struct arq_notify_log nlog = { 0 };
		struct esbv_video_stream *st = esbv_video_stream_new("56:95:a9:a9:cc/38",
								     esbv_video_default_params(),
								     arq_test_on_frame, &nlog);
		esbv_video_stream_sub_add(st);

		uint8_t start_seq = 10;
		double ts = 100.0;
		double eoi_ts = 0.0;
		int drop[3] = { 12, 32, 52 };

		for (int i = 0; i < short_pkts; i++) {
			int is_drop = (i == drop[0] || i == drop[1] || i == drop[2]);
			uint8_t seq = wire_seq_for_idx(start_seq, i);

			if (!is_drop) {
				struct esbv_packet p;
				size_t off = (size_t)i * 31;
				size_t ncopy = (short_len - off) < 31 ? (short_len - off) : 31;

				make_video_esb_pkt(&p, seq, scan_short + off, ncopy, ts, now);
				esbv_video_stream_ingest(st, &p);
				if (i == short_pkts - 1)
					eoi_ts = ts;
			}
			ts += 0.000161;
		}
		/* Duplicate retransmission of an already-received packet within 18 ms */
		{
			struct esbv_packet dup;
			int dup_idx = 20;

			make_video_esb_pkt(&dup, wire_seq_for_idx(start_seq, dup_idx),
					   scan_short + (size_t)dup_idx * 31, 31,
					   eoi_ts + 0.001, now);
			esbv_video_stream_ingest(st, &dup);
		}
		/* Send the 3 dropped packets as post-EOI ARQ retries within 18 ms */
		for (int d = 0; d < 3; d++) {
			struct esbv_packet arq;
			int idx = drop[d];

			make_video_esb_pkt(&arq, wire_seq_for_idx(start_seq, idx),
					   scan_short + (size_t)idx * 31, 31,
					   eoi_ts + 0.004 + (double)d * 0.002, now);
			esbv_video_stream_ingest(st, &arq);
		}
		/* Out-of-window (> 18 ms) packet at +0.036s drains EOI (cutoff = +0.001s) before ARQ */
		{
			struct esbv_packet late;

			make_video_esb_pkt(&late, wire_seq_for_idx(start_seq, drop[0]),
					   scan_short + (size_t)drop[0] * 31, 31,
					   eoi_ts + 0.036, now);
			esbv_video_stream_ingest(st, &late);
		}
		/* Verify pre-ARQ EOI already notified MJPEG viewers with rev == 1 */
		uint64_t pre_arq_seq = esbv_video_stream_latest_seq(st);

		CHECK(pre_arq_seq == 1 && nlog.count == 1 && nlog.seqs[0] == 1);

		/* Now flush remaining reorder buffer so post-EOI ARQ retries drain & repair */
		esbv_video_stream_flush(st);

		struct esbv_video_stats s;

		esbv_video_stream_stats(st, &s);
		CHECK(s.frames_decoded == 1);
		CHECK(s.arq_recovered_packets == 3);
		CHECK(s.arq_repaired_frames == 1);
		CHECK(s.packet_loss_pct == 0.0);

		/* Post-EOI ARQ must advance latest_seq & fire on_frame while keeping frames_decoded == 1 */
		uint64_t post_arq_seq = esbv_video_stream_latest_seq(st);

		CHECK(post_arq_seq == 2 && post_arq_seq > pre_arq_seq);
		CHECK(nlog.count == 2 && nlog.seqs[1] == 2);

		uint8_t *jpg = NULL;
		size_t jlen = 0;
		uint64_t jseq = 0;
		int w = 0, h = 0;

		CHECK(esbv_video_stream_latest_frame(st, NULL, &jpg, &jlen, &jseq));
		CHECK(jlen > 1000 && jseq == 2);
		CHECK(jpeg_get_sof0_dims(jpg, jlen, &w, &h) && w == 480 && h == 272);
		free(jpg);
		esbv_video_stream_sub_del(st);
		esbv_video_stream_free(st);
	}

	/* 7B. Mid-frame Selective ARQ gap-fill (no frame abort, frontier preserved) */
	{
		struct esbv_video_stream *st = esbv_video_stream_new("56:95:a9:a9:cc/38",
								     esbv_video_default_params(),
								     NULL, NULL);
		esbv_video_stream_sub_add(st);

		uint8_t start_seq = 20;
		double ts = 200.0;

		for (int i = 0; i < short_pkts; i++) {
			if (i == 8 || i == 25) {
				ts += 0.000161;
				continue;
			}
			struct esbv_packet p;
			size_t off = (size_t)i * 31;
			size_t ncopy = (short_len - off) < 31 ? (short_len - off) : 31;

			make_video_esb_pkt(&p, wire_seq_for_idx(start_seq, i),
					   scan_short + off, ncopy, ts, now);
			esbv_video_stream_ingest(st, &p);
			ts += 0.000161;

			/* Mid-frame backward retry right after i=12 (dseq >= 238) */
			if (i == 12) {
				struct esbv_packet arq1;

				make_video_esb_pkt(&arq1, wire_seq_for_idx(start_seq, 8),
						   scan_short + 8 * 31, 31, ts, now);
				esbv_video_stream_ingest(st, &arq1);
				ts += 0.000161;
			}
			/* Mid-frame deeper jump retry right after i=50 (dseq > 20, dt < 220us) */
			if (i == 50) {
				struct esbv_packet arq2;

				make_video_esb_pkt(&arq2, wire_seq_for_idx(start_seq, 25),
						   scan_short + 25 * 31, 31, ts, now);
				esbv_video_stream_ingest(st, &arq2);
				ts += 0.000161;
			}
		}
		esbv_video_stream_flush(st);

		struct esbv_video_stats s;

		esbv_video_stream_stats(st, &s);
		CHECK(s.frames_decoded == 1);
		CHECK(s.arq_recovered_packets == 2);
		CHECK(s.arq_repaired_frames == 1);
		CHECK(s.packet_loss_pct == 0.0);

		uint8_t *jpg = NULL;
		size_t jlen = 0;
		int w = 0, h = 0;

		CHECK(esbv_video_stream_latest_frame(st, NULL, &jpg, &jlen, NULL));
		CHECK(jpeg_get_sof0_dims(jpg, jlen, &w, &h) && w == 480 && h == 272);
		free(jpg);
		esbv_video_stream_sub_del(st);
		esbv_video_stream_free(st);
	}

	/* 7C. Corrupt ARQ payload rejected by Huffman check + interior EOI rejected */
	{
		struct esbv_video_stream *st = esbv_video_stream_new("56:95:a9:a9:cc/38",
								     esbv_video_default_params(),
								     NULL, NULL);
		esbv_video_stream_sub_add(st);

		uint8_t start_seq = 30;
		double ts = 300.0;
		double eoi_ts = 0.0;
		int drop_idx = 20;

		for (int i = 0; i < short_pkts; i++) {
			if (i != drop_idx) {
				struct esbv_packet p;
				size_t off = (size_t)i * 31;
				size_t ncopy = (short_len - off) < 31 ? (short_len - off) : 31;

				make_video_esb_pkt(&p, wire_seq_for_idx(start_seq, i),
						   scan_short + off, ncopy, ts, now);
				esbv_video_stream_ingest(st, &p);
				if (i == short_pkts - 1)
					eoi_ts = ts;
			}
			ts += 0.000161;
		}
		/* Interior slot containing FF D9 must be rejected outright */
		{
			uint8_t bad_eoi[31];
			struct esbv_packet p;

			memset(bad_eoi, 0x33, sizeof(bad_eoi));
			bad_eoi[10] = 0xFF;
			bad_eoi[11] = 0xD9;
			make_video_esb_pkt(&p, wire_seq_for_idx(start_seq, drop_idx),
					   bad_eoi, 31, eoi_ts + 0.002, now);
			esbv_video_stream_ingest(st, &p);
		}
		/* Corrupt Huffman payload: slotted, but fails esbv_count_clean_mcus_420 */
		{
			uint8_t corrupt[31];
			struct esbv_packet p;

			for (int k = 0; k < 31; k++)
				corrupt[k] = (k & 1) ? 0x55 : 0xFF;
			make_video_esb_pkt(&p, wire_seq_for_idx(start_seq, drop_idx),
					   corrupt, 31, eoi_ts + 0.004, now);
			esbv_video_stream_ingest(st, &p);
		}
		esbv_video_stream_flush(st);

		struct esbv_video_stats s;

		esbv_video_stream_stats(st, &s);
		CHECK(s.arq_recovered_packets == 1);
		CHECK(s.arq_repaired_frames == 0);
		esbv_video_stream_sub_del(st);
		esbv_video_stream_free(st);
	}

	/* 7D. Multi-cycle (>254 pkt) ambiguous hole guard vs unique hole recovery */
	{
		struct esbv_video_stream *st = esbv_video_stream_new("56:95:a9:a9:cc/38",
								     esbv_video_default_params(),
								     NULL, NULL);
		esbv_video_stream_sub_add(st);

		uint8_t start_seq = 10;
		double ts = 400.0;
		double eoi_ts = 0.0;
		int ambig1 = 20;
		int ambig2 = 20 + 254;
		int uniq = 300;

		for (int i = 0; i < long_pkts; i++) {
			uint8_t seq = wire_seq_for_idx(start_seq, i);

			if (i != ambig1 && i != ambig2 && i != uniq) {
				struct esbv_packet p;
				size_t off = (size_t)i * 31;
				size_t ncopy = (long_len - off) < 31 ? (long_len - off) : 31;

				make_video_esb_pkt(&p, seq, scan_long + off, ncopy, ts, now);
				esbv_video_stream_ingest(st, &p);
				if (i == long_pkts - 1)
					eoi_ts = ts;
			}
			if (seq == 254)
				ts += 0.0091;
			else
				ts += 0.000161;
		}
		/* Ambiguous seq matches BOTH ambig1 and ambig2 -> must be skipped */
		{
			struct esbv_packet p;

			make_video_esb_pkt(&p, wire_seq_for_idx(start_seq, ambig1),
					   scan_long + (size_t)ambig1 * 31, 31,
					   eoi_ts + 0.002, now);
			esbv_video_stream_ingest(st, &p);
		}
		/* Unique seq matches ONLY uniq -> must be recovered & repair its row */
		{
			struct esbv_packet p;

			make_video_esb_pkt(&p, wire_seq_for_idx(start_seq, uniq),
					   scan_long + (size_t)uniq * 31, 31,
					   eoi_ts + 0.004, now);
			esbv_video_stream_ingest(st, &p);
		}
		esbv_video_stream_flush(st);

		struct esbv_video_stats s;

		esbv_video_stream_stats(st, &s);
		CHECK(s.arq_recovered_packets == 1);
		CHECK(s.arq_repaired_frames == 1);
		esbv_video_stream_sub_del(st);
		esbv_video_stream_free(st);
	}

	/* 7E. Idle-viewer path: older queued idle frame + post-EOI ARQ chronological repair */
	{
		struct esbv_video_stream *st = esbv_video_stream_new("56:95:a9:a9:cc/38",
								     esbv_video_default_params(),
								     NULL, NULL);
		/* Frame 1: clean frame queued in idle_pending[0] */
		double ts = 500.0;

		for (int i = 0; i < short_pkts; i++) {
			struct esbv_packet p;
			size_t off = (size_t)i * 31;
			size_t ncopy = (short_len - off) < 31 ? (short_len - off) : 31;

			make_video_esb_pkt(&p, wire_seq_for_idx(10, i),
					   scan_short + off, ncopy, ts, now);
			esbv_video_stream_ingest(st, &p);
			ts += 0.000161;
		}
		/* Frame 2: 2 holes queued in idle_pending[1] + repaired via post-EOI ARQ */
		uint8_t start_seq = 50;
		double eoi_ts = 0.0;

		ts += 0.050;
		for (int i = 0; i < short_pkts; i++) {
			if (i != 15 && i != 40) {
				struct esbv_packet p;
				size_t off = (size_t)i * 31;
				size_t ncopy = (short_len - off) < 31 ? (short_len - off) : 31;

				make_video_esb_pkt(&p, wire_seq_for_idx(start_seq, i),
						   scan_short + off, ncopy, ts, now + 50);
				esbv_video_stream_ingest(st, &p);
				if (i == short_pkts - 1)
					eoi_ts = ts;
			}
			ts += 0.000161;
		}
		struct esbv_packet arq1, arq2;

		make_video_esb_pkt(&arq1, wire_seq_for_idx(start_seq, 15),
				   scan_short + 15 * 31, 31, eoi_ts + 0.002, now + 52);
		make_video_esb_pkt(&arq2, wire_seq_for_idx(start_seq, 40),
				   scan_short + 40 * 31, 31, eoi_ts + 0.004, now + 54);
		esbv_video_stream_ingest(st, &arq1);
		esbv_video_stream_ingest(st, &arq2);
		esbv_video_stream_flush(st);

		struct esbv_video_stats s;

		esbv_video_stream_stats(st, &s);
		CHECK(s.frames_decoded == 2);
		CHECK(s.arq_recovered_packets == 2);
		CHECK(s.arq_repaired_frames == 1);
		CHECK(esbv_video_stream_latest_seq(st) == 3);

		uint8_t *jpg = NULL;
		size_t jlen = 0;
		uint64_t jseq = 0;
		int w = 0, h = 0;

		CHECK(esbv_video_stream_latest_frame(st, NULL, &jpg, &jlen, &jseq));
		CHECK(jseq == 3);
		CHECK(jpeg_get_sof0_dims(jpg, jlen, &w, &h) && w == 480 && h == 272);
		free(jpg);
		esbv_video_stream_free(st);
	}

	free(scan_short);
	free(scan_long);
	g_passed++;
}

static void test_classifier_2pps_marker_bypass(void)
{
	struct esbv_tracker *tr = esbv_tracker_new(esbv_classifier_default_cfg());
	int64_t now = esbv_now_utc_ms();
	int64_t base = now - 2200;

	/* 8A. Weak camera at ~2.7 pps with >= 2 verified JPEG markers -> VIDEO_TX */
	for (int i = 0; i < 6; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01;
		raw[1] = 20;
		raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_HAVE_DBM;
		raw[5] = 0xbf;
		raw[6] = 0xa1;
		raw[7] = 2;
		raw[10] = 32;
		raw[12] = 0x12; raw[13] = 0x34; raw[14] = 0x56; raw[15] = 0x78; raw[16] = 0x10;
		raw[18] = (uint8_t)(i + 1);
		if (i == 0 || i == 3) {
			/* video_start: 5a 5a 5a 5a */
			raw[19] = 0x5a; raw[20] = 0x5a; raw[21] = 0x5a; raw[22] = 0x5a;
		} else if (i == 1 || i == 4) {
			/* video_rst: FF D0 */
			raw[23] = 0xFF; raw[24] = 0xD0;
		} else {
			/* video_eoi: FF D9 */
			raw[28] = 0xFF; raw[29] = 0xD9;
		}
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.timestamp = 100.0 + (double)i * 0.360;
		p.received_at_ms = base + (int64_t)i * 360;
		esbv_tracker_ingest(tr, &p);
	}

	/* 8B. Non-video 32B ShockBurst bursts (zero JPEG markers) at ~4.5 pps -> OTHER */
	for (int i = 0; i < 10; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01; raw[1] = 24; raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_HAVE_DBM;
		raw[5] = 0xbf; raw[6] = 0xa1; raw[7] = 2; raw[10] = 32;
		raw[12] = 0x22; raw[13] = 0x34; raw[14] = 0x56; raw[15] = 0x78; raw[16] = 0x20;
		raw[18] = (uint8_t)(i + 1);
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		CHECK(strcmp(p.decoded.kind, "video_burst") == 0);
		p.timestamp = 100.0 + (double)i * 0.220;
		p.received_at_ms = base + (int64_t)i * 220;
		esbv_tracker_ingest(tr, &p);
	}

	/* 8C. Ultra-sparse < 2.0 pps (~0.9 pps) even with 5 markers -> OTHER */
	for (int i = 0; i < 5; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01; raw[1] = 28; raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_HAVE_DBM;
		raw[5] = 0xbf; raw[6] = 0xa1; raw[7] = 2; raw[10] = 32;
		raw[12] = 0x32; raw[13] = 0x34; raw[14] = 0x56; raw[15] = 0x78; raw[16] = 0x30;
		raw[18] = (uint8_t)(i + 1);
		raw[19] = 0x5a; raw[20] = 0x5a; raw[21] = 0x5a; raw[22] = 0x5a;
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.timestamp = 100.0 + (double)i * 1.100;
		p.received_at_ms = (now - 4500) + (int64_t)i * 1100;
		esbv_tracker_ingest(tr, &p);
	}

	/* 8D. Only 1 JPEG marker at ~4.5 pps (marker_pkt == 1 < 2) -> OTHER */
	for (int i = 0; i < 10; i++) {
		uint8_t raw[50] = { 0 };

		raw[0] = 0x01; raw[1] = 32; raw[2] = 5;
		raw[3] = ESBV_FLAG_CRC16 | ESBV_FLAG_HAVE_DBM;
		raw[5] = 0xbf; raw[6] = 0xa1; raw[7] = 2; raw[10] = 32;
		raw[12] = 0x42; raw[13] = 0x34; raw[14] = 0x56; raw[15] = 0x78; raw[16] = 0x40;
		raw[18] = (uint8_t)(i + 1);
		if (i == 0) {
			raw[19] = 0x5a; raw[20] = 0x5a; raw[21] = 0x5a; raw[22] = 0x5a;
		}
		struct esbv_packet p;

		CHECK(esbv_parse_esb_frame(raw, sizeof(raw), &p) == 0);
		p.timestamp = 100.0 + (double)i * 0.220;
		p.received_at_ms = base + (int64_t)i * 220;
		esbv_tracker_ingest(tr, &p);
	}

	struct esbv_stats_snapshot st;
	int n = 0;
	struct esbv_device_summary *devs = esbv_tracker_snapshot(tr, 1, &st, &n);

	CHECK(n == 4);
	CHECK(st.video_tx_devices == 1);
	int saw_weak_cam = 0, saw_burst_other = 0, saw_sparse_other = 0, saw_single_other = 0;

	for (int i = 0; i < n; i++) {
		if (strncmp(devs[i].id, "12:34:56:78:10", 14) == 0) {
			CHECK(devs[i].is_video_tx == 1 && devs[i].category == ESBV_CAT_VIDEO_TX);
			int found_reason = 0;

			for (int r = 0; r < devs[i].reason_count; r++) {
				if (strstr(devs[i].reasons[r], "marker bypass") != NULL)
					found_reason = 1;
			}
			CHECK(found_reason);
			saw_weak_cam = 1;
		} else if (strncmp(devs[i].id, "22:34:56:78:20", 14) == 0) {
			CHECK(devs[i].is_video_tx == 0 && devs[i].category == ESBV_CAT_OTHER);
			saw_burst_other = 1;
		} else if (strncmp(devs[i].id, "32:34:56:78:30", 14) == 0) {
			CHECK(devs[i].is_video_tx == 0 && devs[i].category == ESBV_CAT_OTHER);
			saw_sparse_other = 1;
		} else if (strncmp(devs[i].id, "42:34:56:78:40", 14) == 0) {
			CHECK(devs[i].is_video_tx == 0 && devs[i].category == ESBV_CAT_OTHER);
			saw_single_other = 1;
		}
	}
	CHECK(saw_weak_cam && saw_burst_other && saw_sparse_other && saw_single_other);

	free(devs);
	esbv_tracker_free(tr);
	g_passed++;
}

int main(void)
{
	test_pcap_headers_and_real_frames();
	test_classifier_separation_and_ghosts();
	test_jpeg_mcu_splice_black_and_transcode();
	test_dual_anchor_row_assignment();
	test_video_reorder_high_detail_tdm_wrap_and_lazy();
	test_json_escaping_and_formatting();
	test_selective_arq_harvester();
	test_classifier_2pps_marker_bypass();
	printf("esb_video_check: %d/%d test groups passed\n", g_passed, g_passed);
	return 0;
}
