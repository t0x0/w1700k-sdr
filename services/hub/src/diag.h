// SPDX-License-Identifier: MIT
#ifndef W1700K_HUB_DIAG_H
#define W1700K_HUB_DIAG_H

#include <stddef.h>

struct diag_paths {
	const char *root;		/* optional prefix for all default paths (tests) */
	const char *hwmon_dir;		/* default "/sys/class/hwmon" */
	const char *work_dir;		/* default "/work" */
	const char *net_dir;		/* default "/sys/class/net" */
	const char *state_file;		/* default "/tmp/w1700k-state.json" */
	const char *board_file;		/* default "/proc/device-tree/chosen/w1700k,board" */
	const char *meminfo_file;	/* default "/proc/meminfo" */
	const char *uptime_file;	/* default "/proc/uptime" */
};

struct diag_svc_in {
	const char *id;
	const char *daemon;
	const char *state;
	int running;
	int held;
};

struct diag_sys_in {
	int cpu_valid;
	double cpu_pct;
	int ota_pending;
	int ota_known;
	long self_pid;
};

/* Redact serials (W1700K/W1701K/XR1710G*), MACs, IPv4s, SSH/PEM keys, and
 * SSID/PSK/password/token key=value pairs. Always NUL-terminates out (when cap > 0). */
size_t diag_redact_text(const char *in, char *out, size_t cap);

/* Collect and render a read-only sanitized diagnostic snapshot (never mounts /durable,
 * never writes NAND). When want_txt==0 renders JSON; when want_txt!=0 renders plain text.
 * Returns written length (>0) or -1 on buffer overflow. */
int diag_build(const struct diag_paths *paths, const struct diag_sys_in *sys_in,
	       const struct diag_svc_in *svcs_in, int n_svcs_in,
	       int want_txt, char *buf, size_t cap);

#endif
