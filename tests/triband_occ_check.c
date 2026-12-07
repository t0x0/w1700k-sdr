// SPDX-License-Identifier: MIT
/* Native C unit/ASAN+UBSAN test harness for services/common/src/triband_occ.{h,c}
 * and MT7996 tri-band patch-SRAM ABI invariants.
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "hw/mt7996/probe_page.h"
#include "dsp/occ_layout.h"
#include "triband_occ.h"

static void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void fill_valid_fixture(uint32_t hdr[TRIBAND_OCC_HDR_WORDS],
			       uint32_t bands[TRIBAND_OCC_BANDS][TRIBAND_OCC_BAND_WORDS],
			       uint32_t seq_after[TRIBAND_OCC_BANDS])
{
	memset(hdr, 0, sizeof(uint32_t) * TRIBAND_OCC_HDR_WORDS);
	memset(bands, 0, sizeof(uint32_t) * TRIBAND_OCC_BANDS * TRIBAND_OCC_BAND_WORDS);

	hdr[0] = MT7996_PROBE_TRIBAND_MAGIC_VAL;
	hdr[1] = MT7996_PROBE_TRIBAND_VER_VAL;
	hdr[2] = MT7996_PROBE_TRIBAND_EN_ON;
	hdr[3] = MT7996_PROBE_TRIBAND_ST_RUNNING;
	hdr[4] = 0u; /* Band 0 streaming */
	hdr[5] = 0x7u; /* DSP0 + DSP1 + DSP2 */
	hdr[6] = 150u;
	hdr[9] = 42000u;
	hdr[10] = 123u;
	hdr[11] = 0u;

	const uint32_t los[3] = { 2442u, 5250u, 6105u };
	const uint32_t bws[3] = { 80u, 160u, 160u };
	const int16_t nfs[3] = { -940, -965, -980 };
	const int16_t pks[3] = { -425, -510, -720 };
	const uint16_t busys[3] = { 345u, 185u, 45u };
	const uint16_t strongs[3] = { 125u, 60u, 15u };

	for (uint32_t b = 0u; b < TRIBAND_OCC_BANDS; b++) {
		uint32_t flags = MT7996_PROBE_TRIBAND_BF_VALID | MT7996_PROBE_TRIBAND_BF_ACTIVE |
				 MT7996_PROBE_TRIBAND_BF_LEARNED |
				 HW_PREP(MT7996_PROBE_TRIBAND_BF_DSP_CORE, b) |
				 HW_PREP(MT7996_PROBE_TRIBAND_BF_ICAP_SRC, b);

		if (b == 0u)
			flags |= MT7996_PROBE_TRIBAND_BF_STREAMING;
		else
			flags |= MT7996_PROBE_TRIBAND_BF_WINDOW;

		bands[b][0] = 10u + 2u * b;
		bands[b][1] = flags;
		bands[b][2] = los[b];
		bands[b][3] = bws[b];
		bands[b][4] = (uint32_t)(uint16_t)nfs[b] | ((uint32_t)(uint16_t)pks[b] << 16);
		bands[b][5] = (uint32_t)busys[b] | ((uint32_t)strongs[b] << 16);
		bands[b][6] = 100u + b;
		bands[b][7] = 5000u + b * 10u;

		for (uint32_t w = 0u; w < MT7996_PROBE_TRIBAND_BIN_WORDS; w++) {
			uint32_t packed = 0u;

			for (uint32_t j = 0u; j < 4u; j++) {
				uint32_t k = w * 4u + j;
				/* Put a strong peak at bin 17 (in 16-bin group 4 -> bins 16..19). */
				uint8_t raw = (k == 17u) ? 180u : (uint8_t)(60u + b * 4u);

				packed |= (uint32_t)raw << (8u * j);
			}
			bands[b][8u + w] = packed;
		}
		seq_after[b] = bands[b][0];
	}
}

static void test_abi_bounds(void)
{
	assert(MT7996_PROBE_TRIBAND_BASE >= MT7996_PROBE_WM_RES + MT7996_PROBE_RES_SIZE);
	assert(MT7996_PROBE_TRIBAND_BASE + 4u * MT7996_PROBE_TRIBAND_TOTAL_WORDS <=
	       MT7996_PROBE_TRIBAND_DMA_TX);
	assert(MT7996_PROBE_TRIBAND_DMA_RX + 64u <= MT7996_PROBE_TRIBAND_END);
	assert(MT7996_PROBE_TRIBAND_END <= MT7996_PROBE_OWN_WM_STATUS);
	assert(MT7996_PROBE_TRIBAND_BASE >= MT7996_PROBE_HOST_FIRST);
	assert(MT7996_PROBE_TRIBAND_END - 4u <= MT7996_PROBE_HOST_LAST);
	assert(sizeof(struct occ_fast_summary) == 4u * OCC_FAST_WORDS);
	assert(OCC_REPORT + sizeof(struct occ_report) <= OCC_FAST_SUMMARY);
	assert(OCC_FAST_SUMMARY + sizeof(struct occ_fast_summary) <= OCC_SAMPLE_AT);
}

static void test_valid_and_json(void)
{
	uint32_t hdr[TRIBAND_OCC_HDR_WORDS];
	uint32_t bands[TRIBAND_OCC_BANDS][TRIBAND_OCC_BAND_WORDS];
	uint32_t seq_after[TRIBAND_OCC_BANDS];
	struct triband_occ_tracker tr;
	struct triband_occ_snapshot snap;
	char buf[4096];

	memset(&tr, 0, sizeof(tr));
	fill_valid_fixture(hdr, bands, seq_after);
	assert(triband_occ_parse_words(hdr, bands, seq_after, 10000u, &tr, &snap) == 0);
	assert(snap.available == 1);
	assert(snap.active_band == 0);
	assert(snap.dsp_mask == 7u);
	assert(snap.updates == 123u);

	assert(snap.bands[0].valid == 1 && snap.bands[0].fresh == 1 && snap.bands[0].streaming == 1);
	assert(snap.bands[0].lo_mhz == 2442u && snap.bands[0].bw_mhz == 80u);
	assert(fabsf(snap.bands[0].noise_floor_db - (-94.0f)) < 0.05f);
	assert(fabsf(snap.bands[0].peak_db - (-42.5f)) < 0.05f);
	assert(fabsf(snap.bands[0].busy_pct - 34.5f) < 0.05f);
	assert(snap.bands[0].dsp_core == 0u);

	assert(snap.bands[1].valid == 1 && snap.bands[1].fresh == 1 && snap.bands[1].window_snap == 1);
	assert(snap.bands[1].lo_mhz == 5250u && snap.bands[1].dsp_core == 1u);

	assert(snap.bands[2].valid == 1 && snap.bands[2].fresh == 1 && snap.bands[2].window_snap == 1);
	assert(snap.bands[2].lo_mhz == 6105u && snap.bands[2].dsp_core == 2u);

	/* Bin 17 raw=180 -> 180 * 0.5 - 128 = -38.0 dBFS. */
	assert(fabsf(snap.bands[0].bins_db[17] - (-38.0f)) < 0.01f);

	/* 16-bin JSON downsampling preserves peak -38.0 in group 4. */
	size_t n16 = triband_occ_format_json(&snap, 16u, buf, sizeof(buf));
	assert(n16 > 100u && n16 < sizeof(buf));
	assert(strstr(buf, "\"available\":true") != NULL);
	assert(strstr(buf, "\"id\":\"2g4\"") != NULL);
	assert(strstr(buf, "\"id\":\"5g\"") != NULL);
	assert(strstr(buf, "\"id\":\"6g\"") != NULL);
	assert(strstr(buf, "-38.0") != NULL);

	/* 64-bin JSON fits cleanly too. */
	size_t n64 = triband_occ_format_json(&snap, 64u, buf, sizeof(buf));
	assert(n64 > n16 && n64 < sizeof(buf));

	/* Tiny truncation buffers must never overflow (ASAN checks this strictly). */
	char tiny[12];
	size_t nt = triband_occ_format_json(&snap, 16u, tiny, sizeof(tiny));
	assert(nt < sizeof(tiny) && tiny[sizeof(tiny) - 1] == '\0');
	char one[1];
	assert(triband_occ_format_json(&snap, 16u, one, sizeof(one)) == 0u && one[0] == '\0');
}

static void test_torn_and_stale(void)
{
	uint32_t hdr[TRIBAND_OCC_HDR_WORDS];
	uint32_t bands[TRIBAND_OCC_BANDS][TRIBAND_OCC_BAND_WORDS];
	uint32_t seq_after[TRIBAND_OCC_BANDS];
	struct triband_occ_tracker tr;
	struct triband_occ_snapshot snap;

	memset(&tr, 0, sizeof(tr));
	fill_valid_fixture(hdr, bands, seq_after);

	/* Torn reads: Band 0 odd seq, Band 1 seq changed mid-read, Band 2 clean. */
	bands[0][0] = 11u;
	seq_after[0] = 11u;
	bands[1][0] = 12u;
	seq_after[1] = 14u;
	assert(triband_occ_parse_words(hdr, bands, seq_after, 10000u, &tr, &snap) == 0);
	assert(snap.available == 1);
	assert(snap.bands[0].valid == 0 && snap.bands[0].fresh == 0 && snap.bands[0].stale == 1);
	assert(snap.bands[1].valid == 0 && snap.bands[1].fresh == 0 && snap.bands[1].stale == 1);
	assert(snap.bands[2].valid == 1 && snap.bands[2].fresh == 1 && snap.bands[2].stale == 0);

	/* Host stale tracker: unchanged seq after 5000 ms (> 3000 ms threshold) becomes stale. */
	fill_valid_fixture(hdr, bands, seq_after);
	assert(triband_occ_parse_words(hdr, bands, seq_after, 10000u, &tr, &snap) == 0);
	assert(snap.bands[0].fresh == 1);
	assert(triband_occ_parse_words(hdr, bands, seq_after, 15000u, &tr, &snap) == 0);
	assert(snap.bands[0].valid == 1 && snap.bands[0].stale == 1 && snap.bands[0].fresh == 0);

	/* Advancing seq refreshes it immediately. */
	bands[0][0] = 12u;
	seq_after[0] = 12u;
	assert(triband_occ_parse_words(hdr, bands, seq_after, 15100u, &tr, &snap) == 0);
	assert(snap.bands[0].valid == 1 && snap.bands[0].stale == 0 && snap.bands[0].fresh == 1);
}

static void test_malformed_and_clamping(void)
{
	uint32_t hdr[TRIBAND_OCC_HDR_WORDS];
	uint32_t bands[TRIBAND_OCC_BANDS][TRIBAND_OCC_BAND_WORDS];
	uint32_t seq_after[TRIBAND_OCC_BANDS];
	struct triband_occ_snapshot snap;

	fill_valid_fixture(hdr, bands, seq_after);
	hdr[0] = 0xdeadbeefu;
	assert(triband_occ_parse_words(hdr, bands, seq_after, 1000u, NULL, &snap) == -1);
	assert(snap.available == 0);

	hdr[0] = MT7996_PROBE_TRIBAND_MAGIC_VAL;
	hdr[1] = 99u;
	assert(triband_occ_parse_words(hdr, bands, seq_after, 1000u, NULL, &snap) == -1);
	assert(snap.available == 0);

	/* Out-of-range fields clamped cleanly. */
	fill_valid_fixture(hdr, bands, seq_after);
	hdr[4] = 99u;
	bands[0][1] |= HW_PREP(MT7996_PROBE_TRIBAND_BF_DSP_CORE, 3u);
	bands[0][2] = 999999u;
	bands[0][3] = 9999u;
	bands[0][4] = (uint32_t)(uint16_t)(int16_t)(-32000) | ((uint32_t)(uint16_t)(int16_t)(5000) << 16);
	bands[0][5] = 0xffffffffu;
	assert(triband_occ_parse_words(hdr, bands, seq_after, 1000u, NULL, &snap) == 0);
	assert(snap.active_band == -1);
	assert(snap.bands[0].dsp_core == 0u);
	assert(snap.bands[0].lo_mhz == 0u);
	assert(snap.bands[0].bw_mhz == 0u);
	assert(fabsf(snap.bands[0].noise_floor_db - (-128.0f)) < 0.01f);
	assert(fabsf(snap.bands[0].peak_db - 0.0f) < 0.01f);
	assert(fabsf(snap.bands[0].busy_pct - 100.0f) < 0.01f);
	assert(fabsf(snap.bands[0].strong_pct - 100.0f) < 0.01f);
}

static void test_mock_file_reader(void)
{
	uint32_t hdr[TRIBAND_OCC_HDR_WORDS];
	uint32_t bands[TRIBAND_OCC_BANDS][TRIBAND_OCC_BAND_WORDS];
	uint32_t seq_after[TRIBAND_OCC_BANDS];
	uint8_t raw[MT7996_PROBE_TRIBAND_TOTAL_WORDS * 4u];
	struct triband_occ_tracker tr;
	struct triband_occ_snapshot snap;
	char path[] = "/tmp/triband_occ_test_XXXXXX";
	int fd;

	memset(&tr, 0, sizeof(tr));
	/* Missing path -> graceful unavailable. */
	assert(triband_occ_read_device("/nonexistent/w1700k-triband", &tr, &snap) == -1);
	assert(snap.available == 0);

	fill_valid_fixture(hdr, bands, seq_after);
	for (uint32_t i = 0u; i < TRIBAND_OCC_HDR_WORDS; i++)
		put_le32(raw + 4u * i, hdr[i]);
	for (uint32_t b = 0u; b < TRIBAND_OCC_BANDS; b++)
		for (uint32_t i = 0u; i < TRIBAND_OCC_BAND_WORDS; i++)
			put_le32(raw + 4u * (TRIBAND_OCC_HDR_WORDS + b * TRIBAND_OCC_BAND_WORDS + i), bands[b][i]);

	fd = mkstemp(path);
	assert(fd >= 0);
	assert(write(fd, raw, sizeof(raw)) == (ssize_t)sizeof(raw));
	close(fd);

	assert(triband_occ_read_device(path, &tr, &snap) == 0);
	assert(snap.available == 1);
	assert(snap.bands[1].lo_mhz == 5250u && snap.bands[2].lo_mhz == 6105u);

	unlink(path);
}

int main(void)
{
	test_abi_bounds();
	test_valid_and_json();
	test_torn_and_stale();
	test_malformed_and_clamping();
	test_mock_file_reader();
	puts("triband_occ_check: all checks passed");
	return 0;
}
