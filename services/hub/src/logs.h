// SPDX-License-Identifier: MIT
#ifndef W1700K_HUB_LOGS_H
#define W1700K_HUB_LOGS_H

#include <stddef.h>
#include <stdint.h>

#define LOGS_DEFAULT_DIR      "/run/w1700k-logs"
#define LOGS_DEFAULT_TAIL     200
#define LOGS_MAX_TAIL         500
#define LOGS_CRASH_WINDOW_S   60
#define LOGS_CRASH_THRESHOLD  3

struct svc_restart_info {
	uint64_t restarts;
	int crash_loop;
	int recent_restarts;
	int have_last_exit;
	int64_t last_exit;
	int have_last_code;
	int last_code;
};

/* Strict allowlist check: returns 1 iff svc_id is a known service ID
 * (sniffer, sigwatch, gpsview, spectrum, radar, elrs, esb, esb-video,
 * droneid, sdr, hub, or tx when tx_enabled != 0). Rejects traversal/unknown IDs. */
int logs_valid_service_id(const char *svc_id, int tx_enabled);

/* Read restart/crash-loop metadata from <logs_dir>/<svc_id>.restarts at `now_epoch`.
 * Always initializes *out cleanly (zeros when file is absent or unreadable). */
void logs_read_restarts(const char *logs_dir, const char *svc_id,
			int64_t now_epoch, struct svc_restart_info *out);

/* Read bounded tail (up to `tail_lines`, clamped to [1, LOGS_MAX_TAIL]) across
 * <logs_dir>/<svc_id>.log.1 + <logs_dir>/<svc_id>.log, redact via diag_redact_text(),
 * and render JSON into out[0..cap-1].
 * Returns written length (>0) or -1 on invalid service ID / overflow. */
int logs_build_json(const char *logs_dir, const char *svc_id, int tx_enabled,
		    int tail_lines, int64_t now_epoch, char *out, size_t cap);

#endif
