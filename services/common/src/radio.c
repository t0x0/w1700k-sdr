// SPDX-License-Identifier: MIT
/* Our WM's mailbox from the unit itself (radio.h): what host/w1700k/wm.py and rf.py do over ssh,
 * here against the driver's CTL call, so that the unit brings its own radio up with no host.
 * The order of a bring-up is the host controller's (controller.py _load), which is the one
 * that has run on units: the EEPROM into the WM, BRINGUP, then per band FILTER, SETUP and
 * CAPTURE, the captured band last, SELECT, the gain, and the synthesizers' locks.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "hw/mt7996/probe_page.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "wm/wm.h"

#define IOCTL_WORDS 64u			/* W1700K_SDR_CTL_MAX */
#define STATE_WORDS 12u			/* REQ .. CHUNK1 */
#define POLL_MS 2

#if defined(__clang__)
#define RADIO_SMALL __attribute__((minsize))
#define RADIO_NOINLINE __attribute__((noinline, minsize))
#elif defined(__GNUC__)
#define RADIO_SMALL __attribute__((optimize("Os")))
#define RADIO_NOINLINE __attribute__((noinline, optimize("Os")))
#else
#define RADIO_SMALL
#define RADIO_NOINLINE
#endif

RADIO_SMALL
static int fail(struct radio_err *err, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	if (err)
		vsnprintf(err->text, sizeof(err->text), fmt, ap);
	va_end(ap);
	return -1;
}

RADIO_SMALL
static int rd(const struct radio_io *io, uint32_t addr, uint32_t *out, unsigned int n, struct radio_err *err)
{
	for (unsigned int at = 0; at < n; at += IOCTL_WORDS) {
		unsigned int k = n - at < IOCTL_WORDS ? n - at : IOCTL_WORDS;
		int rc = io->ctl(io->ctx, NULL, NULL, 0, addr + 4 * at, out + at, (int)k);

		if (rc)
			return fail(err, "mailbox read at %#x failed (%d)", addr + 4 * at, rc);
	}
	return 0;
}

RADIO_SMALL
static int wr(const struct radio_io *io, const uint32_t *addr, const uint32_t *val, unsigned int n,
	      struct radio_err *err)
{
	for (unsigned int at = 0; at < n; at += IOCTL_WORDS) {
		unsigned int k = n - at < IOCTL_WORDS ? n - at : IOCTL_WORDS;
		int rc = io->ctl(io->ctx, addr + at, val + at, (int)k, 0, NULL, 0);

		if (rc)
			return fail(err, "mailbox write at %#x failed (%d)", addr[at], rc);
	}
	return 0;
}

RADIO_SMALL
int radio_status(const struct radio_io *io, uint32_t *words, struct radio_err *err)
{
	return rd(io, WM_STATUS, words, WM_STATUS_WORDS, err);
}

RADIO_SMALL
int radio_wait_running(const struct radio_io *io, int timeout_ms, struct radio_err *err)
{
	uint32_t st[WM_STATUS_WORDS], first = 0;
	int seen = 0;

	for (int waited = 0;; waited += 50) {
		if (radio_status(io, st, err))
			return -1;
		if (st[WM_MAGIC_AT / 4] == WM_MAGIC && st[WM_STATE_AT / 4] == WM_STATE_TRAPPED)
			return fail(err, "our WM trapped: cause %#x at %#x", st[WM_TRAP_CAUSE / 4], st[WM_TRAP_EPC / 4]);
		if (st[WM_MAGIC_AT / 4] == WM_MAGIC && st[WM_STATE_AT / 4] == WM_STATE_RUNNING) {
			if (seen && st[WM_BEATS_AT / 4] != first)
				break;
			first = st[WM_BEATS_AT / 4];
			seen = 1;
		}
		if (waited >= timeout_ms)
			return fail(err, st[WM_MAGIC_AT / 4] == WM_MAGIC ? "our WM does not run its loop" : "our WM did not start");
		io->nap(io->ctx, 50);
	}
	if (st[WM_VERSION_AT / 4] != WM_VERSION)
		return fail(err, "the WM is version %u and this program was built for %u: one build for both",
			    st[WM_VERSION_AT / 4], (unsigned int)WM_VERSION);
	return 0;
}

/* ---- programs for the control interpreter (firmware/stream/ctl.h) ---------------------------- */

RADIO_SMALL
static int post(const struct radio_io *io, const uint32_t (*ops)[4], unsigned int n, uint32_t *req,
		struct radio_err *err)
{
	uint32_t st[STATE_WORDS], addr[4 * MT7996_PROBE_CTL_MAX], val[4 * MT7996_PROBE_CTL_MAX], tail_a[3], tail_v[3];

	if (!n || n > MT7996_PROBE_CTL_MAX)
		return fail(err, "a program is 1 to %u ops", MT7996_PROBE_CTL_MAX);
	if (rd(io, MT7996_PROBE_CTL_REQ, st, STATE_WORDS, err))
		return -1;
	if (st[0] != st[1])
		return fail(err, "a program is still running (request %u, acknowledged %u)", st[0], st[1]);
	for (unsigned int k = 0; k < n; k++)
		for (unsigned int i = 0; i < 4; i++) {
			addr[4 * k + i] = MT7996_PROBE_CTL_OP(k) + 4 * i;
			val[4 * k + i] = ops[k][i];
		}
	if (wr(io, addr, val, 4 * n, err))
		return -1;
	*req = st[0] + 1 ? st[0] + 1 : 1;
	tail_a[0] = MT7996_PROBE_CTL_COUNT;
	tail_v[0] = n;
	tail_a[1] = MT7996_PROBE_CTL_CLEANUP;
	tail_v[1] = 0;
	tail_a[2] = MT7996_PROBE_CTL_REQ;
	tail_v[2] = *req;
	return wr(io, tail_a, tail_v, 3, err);
}

/* Until the program is acknowledged: its status, and its first `n` results. */
RADIO_SMALL
static int finish(const struct radio_io *io, uint32_t req, uint32_t *res, unsigned int n, int timeout_ms,
		  uint32_t *status, struct radio_err *err)
{
	uint32_t st[STATE_WORDS];

	for (int waited = 0;; waited += POLL_MS) {
		if (rd(io, MT7996_PROBE_CTL_REQ, st, STATE_WORDS, err))
			return -1;
		if (st[1] == req)
			break;
		if (waited >= timeout_ms) {
			uint32_t wm[WM_STATUS_WORDS];

			if (!radio_status(io, wm, NULL) && wm[WM_STATE_AT / 4] != WM_STATE_RUNNING)
				return fail(err, "our WM trapped: cause %#x at %#x", wm[WM_TRAP_CAUSE / 4],
					    wm[WM_TRAP_EPC / 4]);
			return fail(err, "program %u not acknowledged in %d ms", req, timeout_ms);
		}
		io->nap(io->ctx, POLL_MS);
	}
	*status = st[2];
	return n ? rd(io, MT7996_PROBE_CTL_RES(0), res, n, err) : 0;
}

RADIO_SMALL
static int run(const struct radio_io *io, const uint32_t (*ops)[4], unsigned int n, uint32_t *res,
	       struct radio_err *err)
{
	uint32_t req = 0, status = 0;

	if (post(io, ops, n, &req, err) || finish(io, req, res, res ? n : 0, 2000, &status, err))
		return -1;
	if (status)
		return fail(err, "op %u of a program failed with status %u", status >> 8, status & 0xffu);
	return 0;
}

RADIO_SMALL
int radio_put_eeprom(const struct radio_io *io, const uint8_t *image, struct radio_err *err)
{
	uint32_t st[WM_STATUS_WORDS], ops[MT7996_PROBE_CTL_MAX][4], back[MT7996_PROBE_CTL_MAX], base;
	const unsigned int words = RADIO_EEPROM_BYTES / 4;

	if (radio_status(io, st, err))
		return -1;
	base = st[WM_RADIO_EE / 4];
	for (int pass = 0; pass < 2; pass++)
		for (unsigned int at = 0; at < words; at += MT7996_PROBE_CTL_MAX) {
			unsigned int n = words - at < MT7996_PROBE_CTL_MAX ? words - at : MT7996_PROBE_CTL_MAX;

			for (unsigned int k = 0; k < n; k++) {
				const uint8_t *b = image + 4 * (at + k);

				ops[k][0] = pass ? MT7996_PROBE_CTL_OP_R32 : MT7996_PROBE_CTL_OP_W32;
				ops[k][1] = base + 4 * (at + k);
				ops[k][2] = pass ? 0 : (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
				ops[k][3] = 0;
			}
			if (run(io, (const uint32_t (*)[4])ops, n, pass ? back : NULL, err))
				return -1;
			for (unsigned int k = 0; pass && k < n; k++) {
				const uint8_t *b = image + 4 * (at + k);

				if (back[k] != ((uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24))
					return fail(err, "the EEPROM image did not land in our WM (word %u)", at + k);
			}
		}
	if (radio_status(io, st, err))
		return -1;
	if (st[WM_STATE_AT / 4] != WM_STATE_RUNNING)
		return fail(err, "our WM stopped while it took the EEPROM image");
	return 0;
}

RADIO_SMALL
static int radio_rf_raw(const struct radio_io *io, uint32_t a, uint32_t b, uint32_t c,
			uint32_t *outs, struct radio_err *err)
{
	const uint32_t op[1][4] = { { MT7996_PROBE_CTL_OP_RF, a, b, c } };
	uint32_t req = 0, status = 0, res = 0, block[4 + MT7996_PROBE_CTL_RF_OUT_MAX];

	if (post(io, op, 1, &req, err) || finish(io, req, &res, 1, 2000, &status, err))
		return -1;
	if (status)
		return fail(err, "RF command %u on band %u: status %u at op %u of its program",
			    a & 0xffu, (a >> 8) & 0xffu, status & 0xffu, res >> 8);
	if (rd(io, MT7996_PROBE_CTL_RF_BASE, block, 4 + MT7996_PROBE_CTL_RF_OUT_MAX, err))
		return -1;
	if (outs)
		memcpy(outs, block + 4, MT7996_PROBE_CTL_RF_OUT_MAX * sizeof(*outs));
	return (int)res;
}

RADIO_SMALL
int radio_rf(const struct radio_io *io, uint32_t command, uint32_t band, uint32_t b, uint32_t c,
	     uint32_t *outs, struct radio_err *err)
{
	return radio_rf_raw(io, command | (band << 8), b, c, outs, err);
}

/* ---- radio commands (firmware/radio/radio_cmd.h) ---------------------------------------------- */

RADIO_SMALL
int radio_post(const struct radio_io *io, uint32_t op, const uint32_t *args, uint32_t *req, struct radio_err *err)
{
	uint32_t st[WM_STATUS_WORDS], addr[6], val[6];

	if (radio_status(io, st, err))
		return -1;
	if (st[WM_RADIO_REQ / 4] != st[WM_RADIO_ACK / 4])
		return fail(err, "a radio command is still running");
	*req = st[WM_RADIO_REQ / 4] + 1 ? st[WM_RADIO_REQ / 4] + 1 : 1;
	addr[0] = WM_STATUS + WM_RADIO_OP;
	val[0] = op;
	for (unsigned int i = 0; i < 4; i++) {
		addr[1 + i] = WM_STATUS + WM_RADIO_ARG(i);
		val[1 + i] = args ? args[i] : 0;
	}
	addr[5] = WM_STATUS + WM_RADIO_REQ;
	val[5] = *req;
	return wr(io, addr, val, 6, err);
}

RADIO_SMALL
int radio_acked(const struct radio_io *io, uint32_t req, uint32_t *res, struct radio_err *err)
{
	uint32_t st[WM_STATUS_WORDS];

	if (radio_status(io, st, err))
		return -1;
	if (st[WM_STATE_AT / 4] != WM_STATE_RUNNING)
		return fail(err, "our WM trapped: cause %#x at %#x", st[WM_TRAP_CAUSE / 4], st[WM_TRAP_EPC / 4]);
	if (st[WM_RADIO_ACK / 4] != req)
		return 0;
	*res = st[WM_RADIO_RES / 4];
	if (*res && err)
		snprintf(err->text, sizeof(err->text), "result %u (failure %u at %#x)", *res,
			 st[WM_RADIO_FAIL_CODE / 4], st[WM_RADIO_FAIL_ARG / 4]);
	return 1;
}

RADIO_SMALL
int radio_cmd(const struct radio_io *io, const char *name, uint32_t op, uint32_t a0, uint32_t a1, uint32_t a2,
	      uint32_t a3, int timeout_ms, struct radio_err *err)
{
	const uint32_t args[4] = { a0, a1, a2, a3 };
	struct radio_err why = { "" };
	uint32_t req, res = 0;
	int got;

	if (radio_post(io, op, args, &req, err))
		return -1;
	for (int waited = 0;; waited += 20) {
		got = radio_acked(io, req, &res, &why);
		if (got < 0)
			return fail(err, "%s: %s", name, why.text);
		if (got)
			break;
		if (waited >= timeout_ms)
			return fail(err, "%s did not finish in %d ms", name, timeout_ms);
		io->nap(io->ctx, 20);
	}
	return res ? fail(err, "%s: %s", name, why.text) : 0;
}

RADIO_SMALL
int radio_bring_up(const struct radio_io *io, const struct radio_plan *plan, const uint8_t *eeprom,
		   struct radio_err *err)
{
	/* The other bands as the host controller leaves them, then ours. */
	static const struct { uint32_t band; uint64_t lo; uint32_t bw, filter; } rest[2] = {
		{ 1, 5250000000ull, 3, 320 }, { 2, 6105000000ull, 3, 320 },
	};
	uint32_t outs[MT7996_PROBE_CTL_RF_OUT_MAX];
	int rc;

	if (radio_wait_running(io, 5000, err) || radio_put_eeprom(io, eeprom, err) ||
	    radio_cmd(io, "bringup", RADIO_OP_BRINGUP, 0, 0, 0, 0, 60000, err))
		return -1;
	for (int i = 0; i < 3; i++) {
		uint32_t band = i < 2 ? rest[i].band : 0, bw = i < 2 ? rest[i].bw : plan->bw;
		uint32_t filter = i < 2 ? rest[i].filter : plan->filter_mhz;
		uint64_t lo = i < 2 ? rest[i].lo : plan->lo_hz;

		if (radio_rf(io, MT7996_PROBE_CTL_RF_FILTER, band, filter, 0, NULL, err) < 0 ||
		    radio_cmd(io, "setup", RADIO_OP_SETUP, band, (uint32_t)lo, (uint32_t)(lo >> 32), bw, 60000, err) ||
		    radio_cmd(io, "capture", RADIO_OP_CAPTURE, band, bw, 0, 0, 60000, err))
			return -1;
	}
	if (radio_cmd(io, "select", RADIO_OP_SELECT, 0, 0, 0, 0, 60000, err) || radio_gain(io, plan->lna, plan->lpf, err))
		return -1;
	rc = radio_rf(io, MT7996_PROBE_CTL_RF_LOCKS, 0, 0, 0, outs, err);
	if (rc < 0)
		return -1;
	if (outs[0] & 3u)
		return fail(err, "band 0's synthesizer is not in lock at %.3f MHz; if it stays so, the unit needs "
			    "a power cycle", (double)plan->lo_hz / 1e6);
	return 0;
}

RADIO_SMALL
int radio_gain_band(const struct radio_io *io, uint32_t band, int lna, int lpf, struct radio_err *err)
{
	int rc = lna < 0 ? radio_rf(io, MT7996_PROBE_CTL_RF_GAIN, band, MT7996_PROBE_CTL_RF_GAIN_AGC, 0, NULL, err)
			 : radio_rf(io, MT7996_PROBE_CTL_RF_GAIN, band, (uint32_t)lna, (uint32_t)lpf, NULL, err);

	return rc < 0 ? -1 : 0;
}

RADIO_SMALL
int radio_gain(const struct radio_io *io, int lna, int lpf, struct radio_err *err)
{
	return radio_gain_band(io, 0, lna, lpf, err);
}

RADIO_SMALL
int radio_gain_chain(const struct radio_io *io, uint32_t band, uint32_t chain, int lna, int lpf,
		     struct radio_err *err)
{
	if (band > 0xffu || chain > 0xffu)
		return fail(err, "invalid gain target band %u chain %u", band, chain);
	uint32_t a = MT7996_PROBE_CTL_RF_GAIN_CHAIN | (band << 8) | (chain << 16);
	int rc = lna < 0 ? radio_rf_raw(io, a, MT7996_PROBE_CTL_RF_GAIN_AGC, 0, NULL, err)
			 : radio_rf_raw(io, a, (uint32_t)lna, (uint32_t)lpf, NULL, err);

	return rc < 0 ? -1 : 0;
}

/* ---- Warm-radio fast handoff (T0-07) --------------------------------------------------------- */

static inline uint32_t sha_rotr(uint32_t x, unsigned int n)
{
	return (x >> n) | (x << (32u - n));
}

RADIO_NOINLINE
static void sha256_block(uint32_t h[8], const uint8_t b[64])
{
	static const uint32_t k[64] = {
		0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
		0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
		0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
		0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
		0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
		0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
		0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
		0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
	};
	uint32_t w[64], s[8];

	for (unsigned int i = 0; i < 16u; i++)
		w[i] = ((uint32_t)b[4u * i] << 24) | ((uint32_t)b[4u * i + 1u] << 16) |
		       ((uint32_t)b[4u * i + 2u] << 8) | (uint32_t)b[4u * i + 3u];
	for (unsigned int i = 16u; i < 64u; i++) {
		uint32_t s0 = sha_rotr(w[i - 15u], 7u) ^ sha_rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
		uint32_t s1 = sha_rotr(w[i - 2u], 17u) ^ sha_rotr(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);

		w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
	}
	memcpy(s, h, sizeof(s));
	for (unsigned int i = 0; i < 64u; i++) {
		uint32_t S1 = sha_rotr(s[4], 6u) ^ sha_rotr(s[4], 11u) ^ sha_rotr(s[4], 25u);
		uint32_t ch = (s[4] & s[5]) ^ ((~s[4]) & s[6]);
		uint32_t t1 = s[7] + S1 + ch + k[i] + w[i];
		uint32_t S0 = sha_rotr(s[0], 2u) ^ sha_rotr(s[0], 13u) ^ sha_rotr(s[0], 22u);
		uint32_t maj = (s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]);

		s[7] = s[6];
		s[6] = s[5];
		s[5] = s[4];
		s[4] = s[3] + t1;
		s[3] = s[2];
		s[2] = s[1];
		s[1] = s[0];
		s[0] = t1 + S0 + maj;
	}
	for (unsigned int i = 0; i < 8u; i++)
		h[i] += s[i];
}

RADIO_NOINLINE
static const char *resolve_fw_json_path(const struct radio_warm_opts *opts)
{
	const char *p = opts ? opts->firmware_json : NULL;

	if (!p || !*p)
		p = getenv("W1700K_FIRMWARE_JSON");
	return (p && *p) ? p : RADIO_DEFAULT_FIRMWARE_JSON;
}

RADIO_NOINLINE
static int resolve_warm_path(const struct radio_warm_opts *opts, char *out, size_t cap)
{
	const char *p = opts ? opts->warm_path : NULL;

	if (!p || !*p)
		p = getenv("W1700K_WARM_STATE");
	if (p && *p) {
		size_t len = strlen(p);

		if (len + 1u > cap)
			return -1;
		memcpy(out, p, len + 1u);
		return 0;
	}
	if (opts && opts->state_path && opts->state_path[0]) {
		size_t len = strlen(opts->state_path);

		if (len + 6u > cap)
			return -1;
		memcpy(out, opts->state_path, len);
		memcpy(out + len, ".warm", 6u);
		return 0;
	}
	return -1;
}

RADIO_SMALL
int radio_firmware_sha256(const char *firmware_json_path, char out_hex[RADIO_SHA256_HEX_LEN + 1])
{
	static const uint32_t iv[8] = {
		0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
		0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
	};
	static const char hex[] = "0123456789abcdef";
	const char *path = (firmware_json_path && *firmware_json_path) ? firmware_json_path : resolve_fw_json_path(NULL);
	FILE *f = fopen(path, "rb");
	uint32_t h[8];
	uint8_t blk[64];
	uint64_t total = 0;
	size_t used = 0, n;

	if (!f)
		return -1;
	memcpy(h, iv, sizeof(iv));
	while ((n = fread(blk + used, 1, 64u - used, f)) > 0) {
		total += n;
		used += n;
		if (used == 64u) {
			sha256_block(h, blk);
			used = 0;
		}
	}
	if (ferror(f) || total == 0) {
		fclose(f);
		return -1;
	}
	fclose(f);
	blk[used++] = 0x80u;
	if (used > 56u) {
		memset(blk + used, 0, 64u - used);
		sha256_block(h, blk);
		used = 0;
	}
	memset(blk + used, 0, 56u - used);
	total *= 8ull;
	for (unsigned int i = 0; i < 8u; i++)
		blk[56u + i] = (uint8_t)(total >> (56u - 8u * i));
	sha256_block(h, blk);
	for (unsigned int i = 0; i < 8u; i++)
		for (unsigned int j = 0; j < 8u; j++)
			out_hex[8u * i + j] = hex[(h[i] >> (28u - 4u * j)) & 0xfu];
	out_hex[RADIO_SHA256_HEX_LEN] = '\0';
	return 0;
}

RADIO_SMALL
int radio_read_boot_id(const char *boot_id_path, char *out, size_t cap)
{
	const char *path = (boot_id_path && *boot_id_path) ? boot_id_path : "/proc/sys/kernel/random/boot_id";
	FILE *f;
	size_t n;

	if (!out || cap < 2u)
		return -1;
	out[0] = '\0';
	f = fopen(path, "r");
	if (!f)
		return -1;
	n = fread(out, 1, cap - 1u, f);
	fclose(f);
	while (n > 0 && (out[n - 1u] <= ' '))
		n--;
	out[n] = '\0';
	return n > 0 ? 0 : -1;
}

RADIO_SMALL
int radio_cold_requested(const struct radio_warm_opts *opts)
{
	const char *env;

	if (opts && opts->force_cold)
		return 1;
	env = getenv("W1700K_COLD_BRINGUP");
	return env && (!strcmp(env, "1") || !strcmp(env, "true") || !strcmp(env, "yes") || !strcmp(env, "TRUE"));
}

RADIO_NOINLINE
static int warm_fail(struct radio_warm_info *info, enum radio_warm_reason reason, struct radio_err *err,
		     const char *msg)
{
	if (info) {
		info->reason = reason;
		snprintf(info->detail, sizeof(info->detail), "%s", msg);
	}
	if (err && !err->text[0])
		snprintf(err->text, sizeof(err->text), "%s", msg);
	return -1;
}

static int json_delim(char c)
{
	return c <= ' ' || c == ',' || c == '}' || c == ']';
}

/* Locate JSON value for `key` (returns pointer to first non-whitespace char after ':'). */
RADIO_NOINLINE
static const char *json_val(const char *json, const char *key)
{
	size_t klen = strlen(key);
	const char *p = json;

	while (p && (p = strchr(p, '"')) != NULL) {
		if (!strncmp(p + 1, key, klen) && p[1 + klen] == '"') {
			const char *q = p + 2 + klen;

			while (*q && *q <= ' ')
				q++;
			if (*q == ':') {
				for (q++; *q && *q <= ' '; q++)
					;
				return q;
			}
		}
		for (p++; *p && *p != '"'; p++)
			if (*p == '\\' && p[1])
				p++;
		if (*p == '"')
			p++;
	}
	return NULL;
}

RADIO_NOINLINE
static int json_get_bool(const char *json, const char *key, int *out)
{
	const char *v = json_val(json, key);

	if (!v)
		return 0;
	if (!strncmp(v, "true", 4) && json_delim(v[4])) {
		*out = 1;
		return 1;
	}
	if (!strncmp(v, "false", 5) && json_delim(v[5])) {
		*out = 0;
		return 1;
	}
	return 0;
}

RADIO_NOINLINE
static int json_get_str(const char *json, const char *key, char *out, size_t cap)
{
	const char *v = json_val(json, key);
	size_t o = 0;

	if (!v || *v != '"' || !out || cap == 0)
		return 0;
	for (v++; *v && *v != '"'; v++) {
		if (*v == '\\' && v[1])
			v++;
		if (o + 1u >= cap)
			return 0;
		out[o++] = *v;
	}
	if (*v != '"')
		return 0;
	out[o] = '\0';
	return 1;
}

RADIO_NOINLINE
static int session_is_excluded(const char *s)
{
	static const char *const bad[] = { "tx", "TX", "w1700k-tx", "loopback", "special" };

	if (!s || !*s)
		return 0;
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
		if (!strcmp(s, bad[i]))
			return 1;
	return !strncmp(s, "tx-", 3) || !strncmp(s, "tx_", 3);
}

RADIO_NOINLINE
static int read_small_file(const char *path, char *buf, size_t cap)
{
	FILE *f = (path && *path && buf && cap >= 2u) ? fopen(path, "r") : NULL;
	size_t n;

	if (!f)
		return -1;
	n = fread(buf, 1, cap - 1u, f);
	fclose(f);
	buf[n] = '\0';
	return n > 0 ? 0 : -1;
}

RADIO_SMALL
int radio_warm_check_state(const struct radio_warm_opts *opts, char *fw_sha_out, struct radio_warm_info *info)
{
	static const char *const tx_keys[] = { "tx", "loopback", "special" };
	char want_sha[RADIO_SHA256_HEX_LEN + 1], got_sha[RADIO_SHA256_HEX_LEN + 1];
	char cur_boot[64], st_boot[64], sess[64], mode[32], warm_path[256], json[4096];
	const char *busy;
	int from_warm = 0, flag = 0;

	if (info)
		memset(info, 0, sizeof(*info));
	if (radio_cold_requested(opts))
		return warm_fail(info, RADIO_WARM_FORCED_COLD, NULL, "forced cold");
	if (opts && session_is_excluded(opts->session))
		return warm_fail(info, RADIO_WARM_TX_EXCLUDED, NULL, "tx/special excluded");
	if (radio_firmware_sha256(resolve_fw_json_path(opts), want_sha) != 0)
		return warm_fail(info, RADIO_WARM_FW_SHA_MISMATCH, NULL, "firmware.json missing");
	if (opts && opts->state_path && opts->state_path[0] &&
	    read_small_file(opts->state_path, json, sizeof(json)) == 0) {
		from_warm = 0;
	} else if (resolve_warm_path(opts, warm_path, sizeof(warm_path)) == 0 &&
		   read_small_file(warm_path, json, sizeof(json)) == 0) {
		from_warm = 1;
	} else {
		return warm_fail(info, RADIO_WARM_NO_STATE, NULL, "no warm state");
	}
	if (!json_get_bool(json, "loaded", &flag) || !flag)
		return warm_fail(info, RADIO_WARM_BAD_STATE, NULL, "state not loaded");
	if (from_warm && (!json_get_bool(json, "clean_stop", &flag) || !flag))
		return warm_fail(info, RADIO_WARM_BAD_STATE, NULL, "unclean prior stop");
	for (size_t i = 0; i < sizeof(tx_keys) / sizeof(tx_keys[0]); i++)
		if (json_get_bool(json, tx_keys[i], &flag) && flag)
			return warm_fail(info, RADIO_WARM_TX_EXCLUDED, NULL, "tx/special session");
	if ((json_get_str(json, "firmware_mode", mode, sizeof(mode)) && strcmp(mode, "rx") != 0) ||
	    (json_get_str(json, "session", sess, sizeof(sess)) && session_is_excluded(sess)))
		return warm_fail(info, RADIO_WARM_TX_EXCLUDED, NULL, "tx/special session");
	busy = from_warm ? NULL : json_val(json, "busy");
	if (busy && (strncmp(busy, "null", 4) != 0 || !json_delim(busy[4])))
		return warm_fail(info, RADIO_WARM_BUSY, NULL, "radio busy");
	if (json_get_str(json, "boot_id", st_boot, sizeof(st_boot)) && st_boot[0] &&
	    radio_read_boot_id(opts ? opts->boot_id_path : NULL, cur_boot, sizeof(cur_boot)) == 0 &&
	    strcmp(st_boot, cur_boot) != 0)
		return warm_fail(info, RADIO_WARM_BOOT_MISMATCH, NULL, "boot_id mismatch");
	if ((!json_get_str(json, "firmware_sha256", got_sha, sizeof(got_sha)) &&
	     !json_get_str(json, "fw_sha256", got_sha, sizeof(got_sha))) ||
	    strcmp(got_sha, want_sha) != 0)
		return warm_fail(info, RADIO_WARM_FW_SHA_MISMATCH, NULL, "firmware SHA mismatch");
	if (fw_sha_out)
		memcpy(fw_sha_out, want_sha, RADIO_SHA256_HEX_LEN + 1u);
	return 0;
}

RADIO_SMALL
int radio_warm_probe_wm(const struct radio_io *io, uint32_t required_band_mask, struct radio_warm_info *info,
			struct radio_err *err)
{
	static const uint32_t idle_a[2] = { MT7996_PROBE_OCC_PERIOD, MT7996_PROBE_MACMON_ENABLE };
	static const uint32_t idle_v[2] = { 0u, 0u };
	uint32_t st[WM_STATUS_WORDS], ctl_st[2], first_beat;

	if (!io || !io->ctl || !io->nap || radio_status(io, st, err))
		return warm_fail(info, RADIO_WARM_WM_MAGIC_FAIL, err, "WM probe read failed");
	if (st[WM_MAGIC_AT / 4] != MT7996_PROBE_OWN_WM_MAGIC || st[WM_VERSION_AT / 4] != WM_VERSION ||
	    st[WM_STATE_AT / 4] != WM_STATE_RUNNING)
		return warm_fail(info, RADIO_WARM_WM_MAGIC_FAIL, err, "WM magic/state mismatch");
	if (st[WM_UNLOCK / 4] != 0u)
		return warm_fail(info, RADIO_WARM_WM_UNLOCKED, err, "WM unlocked/loopback");
	if (!(st[WM_RADIO_STATE / 4] & RADIO_STATE_UP))
		return warm_fail(info, RADIO_WARM_WM_NOT_UP, err, "WM radio not up");
	for (uint32_t b = 0; b < RADIO_BANDS_MAX; b++)
		if ((required_band_mask & (1u << b)) && !(st[WM_RADIO_STATE / 4] & RADIO_STATE_CHAN(b)))
			return warm_fail(info, RADIO_WARM_WM_NOT_UP, err, "WM band not ready");
	for (int waited = 0; st[WM_RADIO_REQ / 4] != st[WM_RADIO_ACK / 4]; waited += 5) {
		if (waited >= 50)
			return warm_fail(info, RADIO_WARM_WM_BUSY, err, "WM stream/cmd active");
		io->nap(io->ctx, 5);
		if (radio_status(io, st, err))
			return warm_fail(info, RADIO_WARM_WM_MAGIC_FAIL, err, "WM probe read failed");
	}
	if (rd(io, MT7996_PROBE_CTL_REQ, ctl_st, 2, err) || ctl_st[0] != ctl_st[1])
		return warm_fail(info, RADIO_WARM_WM_BUSY, err, "WM CTL active");
	first_beat = st[WM_BEATS_AT / 4];
	for (int waited = 0;; waited += POLL_MS) {
		if (waited > 0) {
			if (radio_status(io, st, err) || st[WM_MAGIC_AT / 4] != MT7996_PROBE_OWN_WM_MAGIC ||
			    st[WM_STATE_AT / 4] != WM_STATE_RUNNING)
				return warm_fail(info, RADIO_WARM_WM_MAGIC_FAIL, err, "WM stopped");
			if (st[WM_BEATS_AT / 4] != first_beat)
				break;
		}
		if (waited >= 100)
			return warm_fail(info, RADIO_WARM_WM_MAGIC_FAIL, err, "WM heartbeat stalled");
		io->nap(io->ctx, POLL_MS);
	}
	if (wr(io, idle_a, idle_v, 2, err))
		return warm_fail(info, RADIO_WARM_FAST_RECFG_FAIL, err, "idle clear failed");
	return 0;
}

RADIO_SMALL
int radio_warm_reconfigure(const struct radio_io *io, const struct radio_multi_plan *plan,
			   struct radio_warm_info *info, struct radio_err *err)
{
	uint32_t order[RADIO_BANDS_MAX], count = 0, outs[MT7996_PROBE_CTL_RF_OUT_MAX];

	if (!io || !plan || plan->select_band >= RADIO_BANDS_MAX || !(plan->band_mask & (1u << plan->select_band)))
		return warm_fail(info, RADIO_WARM_FAST_RECFG_FAIL, err, "invalid warm plan");
	for (uint32_t b = 0; b < RADIO_BANDS_MAX; b++)
		if (b != plan->select_band && (plan->band_mask & (1u << b)))
			order[count++] = b;
	order[count++] = plan->select_band;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t b = order[i];
		const struct radio_band_cfg *c = &plan->band[b];

		if (radio_cmd(io, "rate", RADIO_OP_RATE, b, c->bw, 0, 0, 10000, err) ||
		    radio_cmd(io, "capture", RADIO_OP_CAPTURE, b, c->bw, 0, 0, 10000, err) ||
		    radio_rf(io, MT7996_PROBE_CTL_RF_FILTER, b, c->filter_mhz, 0, NULL, err) != 0 ||
		    radio_rf(io, MT7996_PROBE_CTL_RF_TUNE, b, (uint32_t)c->lo_hz, (uint32_t)(c->lo_hz >> 32),
			     NULL, err) != 0)
			return warm_fail(info, RADIO_WARM_FAST_RECFG_FAIL, err, "fast reconfigure failed");
	}
	if (radio_cmd(io, "select", RADIO_OP_SELECT, plan->select_band, 0, 0, 0, 10000, err) ||
	    radio_gain_band(io, plan->select_band, plan->lna, plan->lpf, err) ||
	    radio_rf(io, MT7996_PROBE_CTL_RF_LOCKS, 0, 0, 0, outs, err) < 0)
		return warm_fail(info, RADIO_WARM_FAST_RECFG_FAIL, err, "select/gain/locks failed");
	if (info)
		memcpy(info->locks, outs, sizeof(info->locks));
	if (outs[plan->select_band] & 3u)
		return warm_fail(info, RADIO_WARM_FAST_RECFG_FAIL, err, "synthesizer unlocked");
	return 0;
}

static unsigned int mono_diff_ms(const struct timespec *a, const struct timespec *b)
{
	int64_t ns = ((int64_t)b->tv_sec - (int64_t)a->tv_sec) * 1000000000ll +
		     ((int64_t)b->tv_nsec - (int64_t)a->tv_nsec);

	return ns > 0 ? (unsigned int)(ns / 1000000ll) : 0u;
}

RADIO_SMALL
int radio_try_warm_multi(const struct radio_io *io, const struct radio_multi_plan *plan,
			 const struct radio_warm_opts *opts, struct radio_warm_info *info, struct radio_err *err)
{
	struct radio_warm_info local;
	struct radio_warm_info *out = info ? info : &local;
	struct timespec t0, t1;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	if (radio_warm_check_state(opts, NULL, out) != 0)
		return -1;
	/* Consume the warm marker immediately so a crash or unguarded early exit can never
	 * leave a stale clean_stop marker for a later service. */
	radio_warm_invalidate(opts);
	if (opts && opts->acquire_host && opts->acquire_host(opts->hook_ctx) != 0)
		return warm_fail(out, RADIO_WARM_ACQUIRE_FAIL, err, "acquire_host failed");
	if (radio_warm_probe_wm(io, plan ? plan->band_mask : 0u, out, err) != 0)
		return -1;
	if (radio_warm_reconfigure(io, plan, out, err) != 0)
		return -1;
	clock_gettime(CLOCK_MONOTONIC, &t1);
	out->used_warm = 1;
	out->reason = RADIO_WARM_OK;
	out->elapsed_ms = mono_diff_ms(&t0, &t1);
	snprintf(out->detail, sizeof(out->detail), "warm handoff ok in %u ms", out->elapsed_ms);
	fprintf(stderr, "radio: warm handoff ok in %u ms\n", out->elapsed_ms);
	return 0;
}

RADIO_SMALL
int radio_try_warm(const struct radio_io *io, const struct radio_plan *plan, const struct radio_warm_opts *opts,
		   struct radio_warm_info *info, struct radio_err *err)
{
	struct radio_multi_plan mp;

	if (!plan)
		return -1;
	memset(&mp, 0, sizeof(mp));
	mp.band[0] = (struct radio_band_cfg){ .lo_hz = plan->lo_hz, .bw = plan->bw, .filter_mhz = plan->filter_mhz };
	mp.band[1] = (struct radio_band_cfg){ .lo_hz = 5250000000ull, .bw = 3, .filter_mhz = 320 };
	mp.band[2] = (struct radio_band_cfg){ .lo_hz = 6105000000ull, .bw = 3, .filter_mhz = 320 };
	mp.band_mask = 0x7u;
	mp.select_band = 0u;
	mp.lna = plan->lna;
	mp.lpf = plan->lpf;
	return radio_try_warm_multi(io, &mp, opts, info, err);
}

RADIO_SMALL
int radio_warm_mark(const struct radio_warm_opts *opts, int clean_stop)
{
	char path[256], tmp[300], sha[RADIO_SHA256_HEX_LEN + 1], boot[64] = "";
	char text[512];
	const char *sess = (opts && opts->session && opts->session[0]) ? opts->session : "rx";
	FILE *f;
	int n;

	if (resolve_warm_path(opts, path, sizeof(path)) != 0)
		return -1;
	if (session_is_excluded(sess) || radio_firmware_sha256(resolve_fw_json_path(opts), sha) != 0) {
		unlink(path);
		return -1;
	}
	(void)radio_read_boot_id(opts ? opts->boot_id_path : NULL, boot, sizeof(boot));
	n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
	if (n < 0 || (size_t)n >= sizeof(tmp))
		return -1;
	n = snprintf(text, sizeof(text),
		     "{\"boot_id\":\"%s\",\"loaded\":true,\"firmware_sha256\":\"%s\","
		     "\"tx\":false,\"session\":\"%s\",\"clean_stop\":%s,\"bands_ready\":[0,1,2]}\n",
		     boot, sha, sess, clean_stop ? "true" : "false");
	if (n < 0 || (size_t)n >= sizeof(text))
		return -1;
	f = fopen(tmp, "wb");
	if (!f)
		return -1;
	if (fwrite(text, 1, (size_t)n, f) != (size_t)n || fclose(f) != 0) {
		unlink(tmp);
		return -1;
	}
	if (rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

RADIO_SMALL
void radio_warm_invalidate(const struct radio_warm_opts *opts)
{
	char path[256];

	if (resolve_warm_path(opts, path, sizeof(path)) == 0)
		unlink(path);
}
