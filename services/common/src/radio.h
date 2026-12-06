/* SPDX-License-Identifier: MIT */
/* Our WM's mailbox, driven from the unit: radio commands (firmware/radio/radio_cmd.h), RF
 * commands and the control interpreter's programs (firmware/stream/ctl.h), over whatever reaches
 * the mailbox page. On a unit that is the driver's W1700K_SDR_CTL (device.c); in the tests, a
 * model of the WM (sniffer/tests/radio_check.c).
 */
#ifndef SNIFFER_RADIO_H
#define SNIFFER_RADIO_H

#include <stddef.h>
#include <stdint.h>

#include "cal.h"

#define RADIO_EEPROM_BYTES 7680		/* of the unit's calibration image the WM takes */
#define RADIO_BANDS_MAX 3u
#define RADIO_SHA256_HEX_LEN 64u
#define RADIO_DEFAULT_FIRMWARE_JSON "/usr/share/w1700k/firmware/firmware.json"

struct radio_io {
	/* `n` word writes in order, then `n_read` words read from read_addr, all inside the
	 * mailbox page: as W1700K_SDR_CTL does it. 0, or a negative errno. */
	int (*ctl)(void *ctx, const uint32_t *addr, const uint32_t *val, int n, uint32_t read_addr,
		   uint32_t *read, int n_read);
	void (*nap)(void *ctx, int ms);
	void *ctx;
};

struct radio_err {
	char text[200];
};

struct radio_plan {
	uint64_t lo_hz;		/* band 0's LO */
	uint32_t bw;		/* its bandwidth class: 0, 1, 2 for 40, 80, 160 Msps */
	uint32_t filter_mhz;	/* its analog filter */
	int lna, lpf;		/* its gain: LNA 0..4 and LPF 0..9, or lna < 0 for the radio's own AGC */
};

struct radio_band_cfg {
	uint64_t lo_hz;
	uint32_t bw;		/* 0..4 as RADIO_OP_SETUP / RADIO_OP_RATE */
	uint32_t filter_mhz;	/* 20, 40, 80, 160, or 320 */
};

struct radio_multi_plan {
	struct radio_band_cfg band[RADIO_BANDS_MAX];
	uint32_t band_mask;	/* bitmask of bands to configure (bits 0..2) */
	uint32_t select_band;	/* active ICAP band (0..2) */
	int lna, lpf;		/* active band gain, or lna < 0 for AGC */
};

struct radio_warm_opts {
	const char *state_path;		/* e.g. /tmp/w1700k-state.json */
	const char *warm_path;		/* optional companion warm file; NULL -> "<state_path>.warm" */
	const char *firmware_json;	/* NULL -> env W1700K_FIRMWARE_JSON or RADIO_DEFAULT_FIRMWARE_JSON */
	const char *boot_id_path;	/* NULL -> /proc/sys/kernel/random/boot_id */
	const char *session;		/* incoming service name ("sniffer", "esb", ...); "tx" excluded */
	int force_cold;			/* 1 from --cold CLI flag (also honors W1700K_COLD_BRINGUP=1) */
	int (*acquire_host)(void *ctx);	/* optional W1700K_SDR_ACQUIRE_HOST hook before probing WM */
	void *hook_ctx;
};

enum radio_warm_reason {
	RADIO_WARM_OK = 0,
	RADIO_WARM_FORCED_COLD,
	RADIO_WARM_TX_EXCLUDED,
	RADIO_WARM_NO_STATE,
	RADIO_WARM_BAD_STATE,
	RADIO_WARM_BOOT_MISMATCH,
	RADIO_WARM_FW_SHA_MISMATCH,
	RADIO_WARM_BUSY,
	RADIO_WARM_ACQUIRE_FAIL,
	RADIO_WARM_WM_MAGIC_FAIL,
	RADIO_WARM_WM_UNLOCKED,
	RADIO_WARM_WM_NOT_UP,
	RADIO_WARM_WM_BUSY,
	RADIO_WARM_FAST_RECFG_FAIL,
};

struct radio_warm_info {
	int used_warm;
	enum radio_warm_reason reason;
	unsigned int elapsed_ms;
	uint32_t locks[RADIO_BANDS_MAX];
	char detail[160];
};

/* Each returns 0, or -1 with the reason in err. */
int radio_status(const struct radio_io *io, uint32_t *words, struct radio_err *err);
int radio_wait_running(const struct radio_io *io, int timeout_ms, struct radio_err *err);
int radio_put_eeprom(const struct radio_io *io, const uint8_t *image, struct radio_err *err);
int radio_cmd(const struct radio_io *io, const char *name, uint32_t op, uint32_t a0, uint32_t a1, uint32_t a2,
	      uint32_t a3, int timeout_ms, struct radio_err *err);
int radio_gain(const struct radio_io *io, int lna, int lpf, struct radio_err *err);
int radio_gain_band(const struct radio_io *io, uint32_t band, int lna, int lpf, struct radio_err *err);
int radio_gain_chain(const struct radio_io *io, uint32_t band, uint32_t chain, int lna, int lpf,
		     struct radio_err *err);
/* The whole of it, from a WM that has just been downloaded to band 0 selected, set up and in
 * lock. eeprom: RADIO_EEPROM_BYTES. */
int radio_bring_up(const struct radio_io *io, const struct radio_plan *plan, const uint8_t *eeprom,
		   struct radio_err *err);

/* Warm-radio fast handoff helpers (transparently fall back to cold load + radio_bring_up on any
 * mismatch or failure). */
int radio_firmware_sha256(const char *firmware_json_path, char out_hex[RADIO_SHA256_HEX_LEN + 1]);
int radio_read_boot_id(const char *boot_id_path, char *out, size_t cap);
int radio_cold_requested(const struct radio_warm_opts *opts);
int radio_warm_check_state(const struct radio_warm_opts *opts, char *fw_sha_out, struct radio_warm_info *info);
int radio_warm_probe_wm(const struct radio_io *io, uint32_t required_band_mask, struct radio_warm_info *info,
			struct radio_err *err);
int radio_warm_reconfigure(const struct radio_io *io, const struct radio_multi_plan *plan,
			   struct radio_warm_info *info, struct radio_err *err);
int radio_try_warm_multi(const struct radio_io *io, const struct radio_multi_plan *plan,
			 const struct radio_warm_opts *opts, struct radio_warm_info *info, struct radio_err *err);
int radio_try_warm(const struct radio_io *io, const struct radio_plan *plan, const struct radio_warm_opts *opts,
		   struct radio_warm_info *info, struct radio_err *err);
int radio_warm_mark(const struct radio_warm_opts *opts, int clean_stop);
void radio_warm_invalidate(const struct radio_warm_opts *opts);

/* A command that is acknowledged only when what it started has ended (STREAM): post it, then ask.
 * radio_acked: 1 with its result once acknowledged, 0 not yet, -1 the WM is gone. */
int radio_post(const struct radio_io *io, uint32_t op, const uint32_t *args, uint32_t *req, struct radio_err *err);
int radio_acked(const struct radio_io *io, uint32_t req, uint32_t *res, struct radio_err *err);

/* One RF command: its result (0, or the firmware's code for "not in lock"), the result words in
 * outs (16 of them, may be NULL); -1 with the reason. */
int radio_rf(const struct radio_io *io, uint32_t command, uint32_t band, uint32_t b, uint32_t c,
	     uint32_t *outs, struct radio_err *err);

#endif
