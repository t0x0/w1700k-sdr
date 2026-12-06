// SPDX-License-Identifier: MIT
#ifndef W1700K_HUB_HEALTH_H
#define W1700K_HUB_HEALTH_H

#include <stddef.h>
#include <stdint.h>

#define HEALTH_MAX_IFACES 16

enum health_level {
	HEALTH_OK = 0,
	HEALTH_WARN = 1,
	HEALTH_CRIT = 2
};

struct net_iface_info {
	char name[16];			/* sanitized interface name (e.g. "eth1", "lan3", "eth0") */
	char state[16];			/* operstate ("up", "down", "dormant", "unknown", ...) */
	char duplex[8];			/* "full", "half", or "" (unknown -> JSON null) */
	char ipv4[16];			/* primary IPv4 (real /sys/class/net only) or "" (JSON null) */
	int carrier;			/* 0, 1, or -1 (unknown / admin-down) */
	int speed_mbps;			/* >0 Mbps, 0 if down/no-carrier, or -1 (unknown -> JSON null) */
	int mtu;			/* interface MTU (> 0) */
	int internal;			/* 1 for internal DSA CPU master (eth0), 0 for external ports */
};

struct health_paths {
	const char *hwmon_dir;		/* default "/sys/class/hwmon" */
	const char *meminfo_file;	/* default "/proc/meminfo" */
	const char *work_dir;		/* default "/work" */
	const char *net_dir;		/* default "/sys/class/net" */
	const char *net_iface;		/* default "eth1" */
	const char *board_file;		/* default "/proc/device-tree/chosen/w1700k,board" */
	const char *uptime_file;	/* default "/proc/uptime" */
};

struct sys_health {
	int sampled;
	uint64_t last_sample_ms;
	int have_temp;
	double temp_c;			/* hottest valid nct7802 temp (board/remote) in degC */
	int have_fan;
	int fan_rpm;			/* nct7802 fan1_input RPM (0 = stalled when have_fan==1) */
	int have_mem;
	uint64_t mem_avail_mb;		/* MemAvailable in MiB */
	int have_work;
	uint64_t work_free_mb;		/* /work free space in MiB */
	int have_eth1_mbps;
	int eth1_mbps;			/* link speed in Mbps (0 when carrier down) */
	int have_eth1_mtu;
	int eth1_mtu;			/* interface MTU */
	int iface_count;
	struct net_iface_info ifaces[HEALTH_MAX_IFACES];
	int have_board;
	char board[32];			/* sanitized board identifier */
	int have_uptime;
	uint64_t uptime_s;		/* integer uptime seconds */
	int ota_pending;		/* 1 iff unconfirmed OTA is booted & confirmable */
	int ota_known;			/* 1 after at least one clean system-update status-ro probe */
};

void health_paths_defaults(struct health_paths *p);
int health_parse_board(const char *raw, size_t len, char *out, size_t cap);
int health_parse_meminfo(const char *text, uint64_t *out_avail_mb);
int health_parse_uptime(const char *text, uint64_t *out_s);
int health_parse_ota_status(const char *text);
void health_sample_hwmon(const char *hwmon_dir, int *have_temp, double *temp_c,
			 int *have_fan, int *fan_rpm);
void health_sample_net(const char *net_dir, const char *iface,
		       int *have_mbps, int *mbps, int *have_mtu, int *mtu);
int health_sample_all_net(const char *net_dir, struct net_iface_info *out, int max_out);
void health_sample(const struct health_paths *paths, struct sys_health *out, uint64_t now);
enum health_level health_temp_level(int have_temp, double temp_c);
enum health_level health_fan_level(int have_fan, int fan_rpm);

#endif
