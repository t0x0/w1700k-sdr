// SPDX-License-Identifier: MIT
/* Unit tests for Warm-Radio Fast Handoff (T0-07) in services/common/src/radio.c.
 *
 * Exercises a mock WM mailbox page + mock cold-load hook + temporary state/firmware.json files
 * under ASAN + UBSAN, verifying:
 *   (a) healthy matching SHA + WM magic -> warm path taken (skips RESET_MT / BRINGUP)
 *   (b) SHA mismatch (or missing SHA) -> cold fallback
 *   (c) TX / loopback / special session (state JSON or WM_UNLOCK) -> cold fallback
 *   (d) WM magic mismatch / trapped / stalled heartbeat / not up / busy -> cold fallback
 *   (e) fast-path RATE / TUNE / LOCKS failure -> automatic cold fallback
 *   (f) W1700K_COLD_BRINGUP=1 and --cold (force_cold) -> forced cold path
 *   (g) boot_id mismatch, busy session, clean_stop marker, invalidate, SHA-256 test vector
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "hw/mt7996/probe_page.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "wm/wm.h"

#define PAGE_BASE 0x0090b000u
#define PAGE_WORDS 0x1400u
#define EE_BASE 0xe0123400u

struct mock_wm {
	uint32_t page[PAGE_WORDS];
	uint32_t ee[RADIO_EEPROM_BYTES / 4];
	int ctl_calls;
	int acquire_calls;
	int cold_loads;
	int bringup_calls;
	int rate_calls;
	int capture_calls;
	int select_calls;
	int filter_calls;
	int tune_calls;
	int gain_calls;
	int locks_calls;
	int stall_beats;
	int fail_radio_op;		/* -1 = none, else RADIO_OP_* */
	int fail_rf_cmd;		/* -1 = none, else MT7996_PROBE_CTL_RF_* */
	int rf_tune_unlocked;
	int rf_locks_unlocked;
	uint32_t seen_radio_req;
};

static uint32_t *wm_at(struct mock_wm *m, uint32_t addr)
{
	assert(addr >= PAGE_BASE && addr < PAGE_BASE + 4u * PAGE_WORDS && (addr & 3u) == 0);
	return &m->page[(addr - PAGE_BASE) / 4u];
}

static void wm_reset_warm(struct mock_wm *m)
{
	uint32_t *st;

	memset(m, 0, sizeof(*m));
	m->fail_radio_op = -1;
	m->fail_rf_cmd = -1;
	st = wm_at(m, WM_STATUS);
	st[WM_MAGIC_AT / 4] = MT7996_PROBE_OWN_WM_MAGIC;
	st[WM_VERSION_AT / 4] = WM_VERSION;
	st[WM_STATE_AT / 4] = WM_STATE_RUNNING;
	st[WM_RADIO_EE / 4] = EE_BASE;
	st[WM_RADIO_STATE / 4] = RADIO_STATE_UP | RADIO_STATE_CHAN(0) | RADIO_STATE_CHAN(1) | RADIO_STATE_CHAN(2) |
				 RADIO_STATE_CAPTURE(0) | RADIO_STATE_CAPTURE(1) | RADIO_STATE_CAPTURE(2) |
				 RADIO_STATE_SELECTED(0);
	st[WM_UNLOCK / 4] = 0;
}

static void wm_step(struct mock_wm *m)
{
	uint32_t *st = wm_at(m, WM_STATUS);

	if (!m->stall_beats)
		st[WM_BEATS_AT / 4]++;

	if (st[WM_RADIO_REQ / 4] != st[WM_RADIO_ACK / 4] && st[WM_RADIO_REQ / 4] != m->seen_radio_req) {
		uint32_t op = st[WM_RADIO_OP / 4];
		uint32_t band = st[WM_RADIO_ARG(0) / 4];

		m->seen_radio_req = st[WM_RADIO_REQ / 4];
		if (op == RADIO_OP_BRINGUP)
			m->bringup_calls++;
		else if (op == RADIO_OP_RATE)
			m->rate_calls++;
		else if (op == RADIO_OP_CAPTURE)
			m->capture_calls++;
		else if (op == RADIO_OP_SELECT)
			m->select_calls++;

		if ((int)op == m->fail_radio_op) {
			st[WM_RADIO_RES / 4] = RADIO_ERR_HW;
			st[WM_RADIO_FAIL_CODE / 4] = 1;
			st[WM_RADIO_FAIL_ARG / 4] = 0x820e3000u;
		} else {
			st[WM_RADIO_RES / 4] = RADIO_OK;
			if (op == RADIO_OP_BRINGUP)
				st[WM_RADIO_STATE / 4] = RADIO_STATE_UP;
			else if (op == RADIO_OP_SETUP && band < 3u)
				st[WM_RADIO_STATE / 4] |= RADIO_STATE_CHAN(band);
			else if (op == RADIO_OP_CAPTURE && band < 3u)
				st[WM_RADIO_STATE / 4] |= RADIO_STATE_CAPTURE(band);
			else if (op == RADIO_OP_SELECT && band < 3u)
				st[WM_RADIO_STATE / 4] = (st[WM_RADIO_STATE / 4] & ~RADIO_STATE_SELECTED_ANY) |
							 RADIO_STATE_SELECTED(band);
		}
		if (op != RADIO_OP_STREAM)
			st[WM_RADIO_ACK / 4] = st[WM_RADIO_REQ / 4];
	}

	if (*wm_at(m, MT7996_PROBE_CTL_REQ) != *wm_at(m, MT7996_PROBE_CTL_ACK)) {
		uint32_t n = *wm_at(m, MT7996_PROBE_CTL_COUNT), status = 0;

		for (uint32_t k = 0; k < n && !status; k++) {
			uint32_t *op = wm_at(m, MT7996_PROBE_CTL_OP(k));
			uint32_t code = op[0] & 0xffu;

			if (code == MT7996_PROBE_CTL_OP_W32 && op[1] >= EE_BASE &&
			    op[1] < EE_BASE + RADIO_EEPROM_BYTES) {
				m->ee[(op[1] - EE_BASE) / 4u] = op[2];
			} else if (code == MT7996_PROBE_CTL_OP_R32 && op[1] >= EE_BASE &&
				   op[1] < EE_BASE + RADIO_EEPROM_BYTES) {
				*wm_at(m, MT7996_PROBE_CTL_RES(k)) = m->ee[(op[1] - EE_BASE) / 4u];
			} else if (code == MT7996_PROBE_CTL_OP_RF) {
				uint32_t cmd = op[1] & 0xffu;

				if (cmd == MT7996_PROBE_CTL_RF_FILTER)
					m->filter_calls++;
				else if (cmd == MT7996_PROBE_CTL_RF_TUNE)
					m->tune_calls++;
				else if (cmd == MT7996_PROBE_CTL_RF_GAIN)
					m->gain_calls++;
				else if (cmd == MT7996_PROBE_CTL_RF_LOCKS)
					m->locks_calls++;

				if ((int)cmd == m->fail_rf_cmd) {
					status = (k << 8) | MT7996_PROBE_CTL_SPI;
					break;
				}
				if (cmd == MT7996_PROBE_CTL_RF_TUNE && m->rf_tune_unlocked)
					*wm_at(m, MT7996_PROBE_CTL_RES(k)) = MT7996_PROBE_CTL_RF_UNLOCKED;
				else
					*wm_at(m, MT7996_PROBE_CTL_RES(k)) = 0;
				*wm_at(m, MT7996_PROBE_CTL_RF_OUTS) = 3;
				for (uint32_t b = 0; b < 3u; b++)
					*wm_at(m, MT7996_PROBE_CTL_RF_OUT(b)) =
						(cmd == MT7996_PROBE_CTL_RF_LOCKS && m->rf_locks_unlocked) ? 1u : 0u;
			} else {
				status = (k << 8) | MT7996_PROBE_CTL_BAD_OP;
			}
		}
		*wm_at(m, MT7996_PROBE_CTL_STATUS) = status;
		*wm_at(m, MT7996_PROBE_CTL_ACK) = *wm_at(m, MT7996_PROBE_CTL_REQ);
	}
}

static int mock_ctl(void *ctx, const uint32_t *addr, const uint32_t *val, int n, uint32_t read_addr,
		    uint32_t *read, int n_read)
{
	struct mock_wm *m = ctx;

	m->ctl_calls++;
	if (n > 64 || n_read > 64)
		return -EINVAL;
	wm_step(m);
	for (int i = 0; i < n; i++)
		*wm_at(m, addr[i]) = val[i];
	for (int i = 0; i < n_read; i++)
		read[i] = *wm_at(m, read_addr + 4u * (uint32_t)i);
	return 0;
}

static void mock_nap(void *ctx, int ms)
{
	(void)ctx;
	(void)ms;
}

static int mock_acquire(void *ctx)
{
	struct mock_wm *m = ctx;

	m->acquire_calls++;
	return 0;
}

/* Simulates a service's bring-up flow: try warm first, transparently fall back to cold load + bringup. */
static int bring_up_with_fallback(struct mock_wm *m, const struct radio_plan *plan,
				  const struct radio_warm_opts *opts, const uint8_t *eeprom,
				  struct radio_warm_info *winfo)
{
	const struct radio_io io = { .ctl = mock_ctl, .nap = mock_nap, .ctx = m };
	struct radio_err err = { "" };

	if (radio_try_warm(&io, plan, opts, winfo, &err) == 0)
		return 0;
	/* Transparent fallback to cold RESET_MT + DOWNLOAD + radio_bring_up. */
	radio_warm_invalidate(opts);
	m->cold_loads++;
	/* Cold load resets the WM and clears injected warm-path faults. */
	m->fail_radio_op = -1;
	m->fail_rf_cmd = -1;
	m->rf_tune_unlocked = 0;
	m->rf_locks_unlocked = 0;
	m->stall_beats = 0;
	{
		uint32_t *st = wm_at(m, WM_STATUS);

		memset(m->page, 0, sizeof(m->page));
		m->seen_radio_req = 0;
		st[WM_MAGIC_AT / 4] = MT7996_PROBE_OWN_WM_MAGIC;
		st[WM_VERSION_AT / 4] = WM_VERSION;
		st[WM_STATE_AT / 4] = WM_STATE_RUNNING;
		st[WM_RADIO_EE / 4] = EE_BASE;
	}
	err.text[0] = '\0';
	return radio_bring_up(&io, plan, eeprom, &err);
}

static void write_text(const char *path, const char *text)
{
	FILE *f = fopen(path, "wb");

	assert(f != NULL);
	assert(fwrite(text, 1, strlen(text), f) == strlen(text));
	assert(fclose(f) == 0);
}

int main(void)
{
	char tmpdir[] = "/tmp/w1700k-warm-test-XXXXXX";
	char fw_path[256], state_path[256], boot_path[256], vec_path[256], warm_path[272];
	char fw_sha[RADIO_SHA256_HEX_LEN + 1], vec_sha[RADIO_SHA256_HEX_LEN + 1];
	char state_json[1024];
	uint8_t eeprom[RADIO_EEPROM_BYTES];
	struct mock_wm *m = calloc(1, sizeof(*m));
	const struct radio_plan plan = { .lo_hz = 2462500000ull, .bw = 2, .filter_mhz = 320, .lna = 4, .lpf = 9 };
	struct radio_warm_info winfo;

	assert(m != NULL);
	assert(mkdtemp(tmpdir) != NULL);
	for (size_t i = 0; i < sizeof(eeprom); i++)
		eeprom[i] = (uint8_t)(i * 7u + 3u);
	eeprom[0] = 0x90;
	eeprom[1] = 0x79;

	snprintf(fw_path, sizeof(fw_path), "%s/firmware.json", tmpdir);
	snprintf(state_path, sizeof(state_path), "%s/state.json", tmpdir);
	snprintf(warm_path, sizeof(warm_path), "%s/state.json.warm", tmpdir);
	snprintf(boot_path, sizeof(boot_path), "%s/boot_id", tmpdir);
	snprintf(vec_path, sizeof(vec_path), "%s/abc", tmpdir);

	/* 0. Verify RFC 6234 SHA-256 vector ("abc"). */
	write_text(vec_path, "abc");
	assert(radio_firmware_sha256(vec_path, vec_sha) == 0);
	assert(strcmp(vec_sha, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

	write_text(fw_path, "{\"schema\":4,\"containers\":[{\"role\":\"wm\",\"sha256\":\"1111\"}]}\n");
	write_text(boot_path, "00000000-1111-2222-3333-444444444444\n");
	assert(radio_firmware_sha256(fw_path, fw_sha) == 0);
	assert(strlen(fw_sha) == RADIO_SHA256_HEX_LEN);

	unsetenv("W1700K_COLD_BRINGUP");
	unsetenv("W1700K_WARM_STATE");
	unsetenv("W1700K_FIRMWARE_JSON");

	struct radio_warm_opts opts = {
		.state_path = state_path,
		.firmware_json = fw_path,
		.boot_id_path = boot_path,
		.session = "esb",
		.force_cold = 0,
		.acquire_host = mock_acquire,
		.hook_ctx = m,
	};

	/* (a1) Healthy matching SHA + WM magic via state.json (busy: null) -> warm path taken. */
	wm_reset_warm(m);
	*wm_at(m, MT7996_PROBE_OCC_PERIOD) = 123u;
	*wm_at(m, MT7996_PROBE_MACMON_ENABLE) = 3u;
	snprintf(state_json, sizeof(state_json),
		 "{\"boot_id\":\"00000000-1111-2222-3333-444444444444\",\"loaded\":true,"
		 "\"firmware_sha256\":\"%s\",\"tx\":false,\"session\":\"sniffer\",\"busy\":null}",
		 fw_sha);
	write_text(state_path, state_json);
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 1);
	assert(winfo.reason == RADIO_WARM_OK);
	assert(*wm_at(m, MT7996_PROBE_OCC_PERIOD) == 0u);
	assert(*wm_at(m, MT7996_PROBE_MACMON_ENABLE) == 0u);
	assert(m->cold_loads == 0);
	assert(m->bringup_calls == 0);
	assert(m->rate_calls == 3);
	assert(m->capture_calls == 3);
	assert(m->filter_calls == 3);
	assert(m->tune_calls == 3);
	assert(m->select_calls == 1);
	assert(m->gain_calls == 1);
	assert(m->locks_calls == 1);

	/* (a2) Healthy clean-stop companion warm file (after prior service unlinked state.json) is single-use. */
	wm_reset_warm(m);
	unlink(state_path);
	{
		struct radio_warm_opts prev = opts;
		prev.session = "sniffer";
		assert(radio_warm_mark(&prev, 1) == 0);
	}
	assert(access(state_path, F_OK) != 0);
	assert(access(warm_path, F_OK) == 0);
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 1);
	assert(m->cold_loads == 0);
	assert(m->bringup_calls == 0);
	assert(access(warm_path, F_OK) != 0);
	/* Second attempt without a fresh clean stop must fall back cold (single-use consumption). */
	wm_reset_warm(m);
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_NO_STATE);
	assert(m->cold_loads == 1);

	/* (a3) Multi-band warm handoff selecting band 1 (droneid / radar / sdr). */
	wm_reset_warm(m);
	{
		struct radio_warm_opts prev = opts;
		prev.session = "sniffer";
		assert(radio_warm_mark(&prev, 1) == 0);
	}
	assert(access(warm_path, F_OK) == 0);
	{
		const struct radio_io io = { .ctl = mock_ctl, .nap = mock_nap, .ctx = m };
		struct radio_err err = { "" };
		struct radio_multi_plan mp = {
			.band = {
				[0] = { .lo_hz = 2437000000ull, .bw = 0, .filter_mhz = 40 },
				[1] = { .lo_hz = 5180000000ull, .bw = 0, .filter_mhz = 40 },
				[2] = { .lo_hz = 6135000000ull, .bw = 0, .filter_mhz = 40 },
			},
			.band_mask = 0x7u,
			.select_band = 1u,
			.lna = 3,
			.lpf = 7,
		};

		assert(radio_try_warm_multi(&io, &mp, &opts, &winfo, &err) == 0);
		assert(winfo.used_warm == 1);
		assert(access(warm_path, F_OK) != 0);
		assert((*wm_at(m, WM_STATUS + WM_RADIO_STATE) & RADIO_STATE_SELECTED(1)) != 0);
		assert(m->bringup_calls == 0);
	}

	/* (b) SHA mismatch -> cold fallback. */
	wm_reset_warm(m);
	write_text(state_path,
		   "{\"boot_id\":\"00000000-1111-2222-3333-444444444444\",\"loaded\":true,"
		   "\"firmware_sha256\":\"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\","
		   "\"tx\":false,\"session\":\"sniffer\",\"busy\":null}");
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_FW_SHA_MISMATCH);
	assert(m->cold_loads == 1);
	assert(m->bringup_calls == 1);

	/* (c1) TX session in state JSON -> cold fallback (zero warm WM ioctls). */
	wm_reset_warm(m);
	snprintf(state_json, sizeof(state_json),
		 "{\"boot_id\":\"00000000-1111-2222-3333-444444444444\",\"loaded\":true,"
		 "\"firmware_sha256\":\"%s\",\"tx\":false,\"session\":\"tx\",\"busy\":null}",
		 fw_sha);
	write_text(state_path, state_json);
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_TX_EXCLUDED);
	assert(m->acquire_calls == 0);
	assert(m->cold_loads == 1);
	assert(m->bringup_calls == 1);

	/* (c2) tx:true / loopback:true / special:true -> cold fallback. */
	wm_reset_warm(m);
	snprintf(state_json, sizeof(state_json),
		 "{\"boot_id\":\"00000000-1111-2222-3333-444444444444\",\"loaded\":true,"
		 "\"firmware_sha256\":\"%s\",\"tx\":true,\"session\":\"sniffer\",\"busy\":null}",
		 fw_sha);
	write_text(state_path, state_json);
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_TX_EXCLUDED);
	assert(m->cold_loads == 1);

	/* (c3) WM unlocked / loopback magic in hardware mailbox -> cold fallback. */
	wm_reset_warm(m);
	*wm_at(m, WM_STATUS + WM_UNLOCK) = MT7996_PROBE_OWN_WM_LOOPBACK_MAGIC;
	snprintf(state_json, sizeof(state_json),
		 "{\"boot_id\":\"00000000-1111-2222-3333-444444444444\",\"loaded\":true,"
		 "\"firmware_sha256\":\"%s\",\"tx\":false,\"session\":\"sniffer\",\"busy\":null}",
		 fw_sha);
	write_text(state_path, state_json);
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_WM_UNLOCKED);
	assert(m->cold_loads == 1);

	/* (d1) WM magic mismatch -> cold fallback. */
	wm_reset_warm(m);
	*wm_at(m, WM_STATUS + WM_MAGIC_AT) = 0xdeadbeefu;
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_WM_MAGIC_FAIL);
	assert(m->cold_loads == 1);
	assert(m->bringup_calls == 1);

	/* (d2) WM heartbeat stalled -> cold fallback. */
	wm_reset_warm(m);
	m->stall_beats = 1;
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_WM_MAGIC_FAIL);
	assert(m->cold_loads == 1);

	/* (d3) WM radio not brought up -> cold fallback. */
	wm_reset_warm(m);
	*wm_at(m, WM_STATUS + WM_RADIO_STATE) = 0;
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_WM_NOT_UP);
	assert(m->cold_loads == 1);

	/* (d4) Prior stream still unacknowledged -> cold fallback. */
	wm_reset_warm(m);
	*wm_at(m, WM_STATUS + WM_RADIO_REQ) = 7;
	*wm_at(m, WM_STATUS + WM_RADIO_ACK) = 6;
	m->seen_radio_req = 7;
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_WM_BUSY);
	assert(m->cold_loads == 1);

	/* (e1) Fast-path RATE failure -> automatic cold fallback. */
	wm_reset_warm(m);
	m->fail_radio_op = (int)RADIO_OP_RATE;
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_FAST_RECFG_FAIL);
	assert(m->rate_calls == 1);
	assert(m->cold_loads == 1);
	assert(m->bringup_calls == 1);

	/* (e2) Fast-path TUNE unlocked -> automatic cold fallback. */
	wm_reset_warm(m);
	m->rf_tune_unlocked = 1;
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_FAST_RECFG_FAIL);
	assert(m->tune_calls == 1);
	assert(m->cold_loads == 1);
	assert(m->bringup_calls == 1);

	/* (e3) Fast-path LOCKS unlocked -> automatic cold fallback. */
	wm_reset_warm(m);
	m->rf_locks_unlocked = 1;
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_FAST_RECFG_FAIL);
	assert(m->locks_calls == 2); /* 1 in failed warm + 1 in cold bringup */
	assert(m->cold_loads == 1);

	/* (f1) W1700K_COLD_BRINGUP=1 -> forced cold path (no warm acquire). */
	wm_reset_warm(m);
	assert(setenv("W1700K_COLD_BRINGUP", "1", 1) == 0);
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	unsetenv("W1700K_COLD_BRINGUP");
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_FORCED_COLD);
	assert(m->acquire_calls == 0);
	assert(m->cold_loads == 1);
	assert(m->bringup_calls == 1);

	/* (f2) force_cold (--cold flag) -> forced cold path. */
	wm_reset_warm(m);
	opts.force_cold = 1;
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	opts.force_cold = 0;
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_FORCED_COLD);
	assert(m->cold_loads == 1);

	/* (g) boot_id mismatch -> cold fallback. */
	wm_reset_warm(m);
	snprintf(state_json, sizeof(state_json),
		 "{\"boot_id\":\"99999999-aaaa-bbbb-cccc-dddddddddddd\",\"loaded\":true,"
		 "\"firmware_sha256\":\"%s\",\"tx\":false,\"session\":\"sniffer\",\"busy\":null}",
		 fw_sha);
	write_text(state_path, state_json);
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_BOOT_MISMATCH);
	assert(m->cold_loads == 1);

	/* (h) Active busy session in state.json -> cold fallback. */
	wm_reset_warm(m);
	snprintf(state_json, sizeof(state_json),
		 "{\"boot_id\":\"00000000-1111-2222-3333-444444444444\",\"loaded\":true,"
		 "\"firmware_sha256\":\"%s\",\"tx\":false,\"session\":\"sniffer\","
		 "\"busy\":\"sniffing 802.11\"}",
		 fw_sha);
	write_text(state_path, state_json);
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_BUSY);
	assert(m->cold_loads == 1);

	/* (i) radio_warm_invalidate clears .warm marker -> NO_STATE -> cold fallback. */
	wm_reset_warm(m);
	unlink(state_path);
	assert(radio_warm_mark(&opts, 1) == 0);
	assert(access(warm_path, F_OK) == 0);
	radio_warm_invalidate(&opts);
	assert(access(warm_path, F_OK) != 0);
	assert(bring_up_with_fallback(m, &plan, &opts, eeprom, &winfo) == 0);
	assert(winfo.used_warm == 0);
	assert(winfo.reason == RADIO_WARM_NO_STATE);
	assert(m->acquire_calls == 0);
	assert(m->cold_loads == 1);

	unlink(vec_path);
	unlink(boot_path);
	unlink(state_path);
	unlink(warm_path);
	unlink(fw_path);
	rmdir(tmpdir);
	free(m);
	printf("radio_warm_check: ALL 19 TESTS PASSED\n");
	return 0;
}
