// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include "health.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statvfs.h>

void health_paths_defaults(struct health_paths *p)
{
	p->hwmon_dir = "/sys/class/hwmon";
	p->meminfo_file = "/proc/meminfo";
	p->work_dir = "/work";
	p->net_dir = "/sys/class/net";
	p->net_iface = "eth1";
	p->board_file = "/proc/device-tree/chosen/w1700k,board";
	p->uptime_file = "/proc/uptime";
}

static size_t read_small_file(const char *path, char *buf, size_t cap)
{
	if (!path || !*path || !buf || cap < 2)
		return 0;
	FILE *f = fopen(path, "rb");

	if (!f)
		return 0;
	size_t n = fread(buf, 1, cap - 1, f);

	fclose(f);
	buf[n] = '\0';
	return n;
}

static int read_long_file(const char *path, long *out)
{
	char buf[64];

	if (read_small_file(path, buf, sizeof(buf)) == 0)
		return 0;
	char *end = NULL;

	errno = 0;
	long v = strtol(buf, &end, 10);

	if (end == buf || errno == ERANGE)
		return 0;
	while (*end && isspace((unsigned char)*end))
		end++;
	if (*end != '\0')
		return 0;
	*out = v;
	return 1;
}

static void trim_ws(char *s)
{
	size_t n = strlen(s);

	while (n > 0 && isspace((unsigned char)s[n - 1]))
		s[--n] = '\0';
	size_t lead = 0;

	while (s[lead] && isspace((unsigned char)s[lead]))
		lead++;
	if (lead > 0)
		memmove(s, s + lead, n - lead + 1);
}

int health_parse_board(const char *raw, size_t len, char *out, size_t cap)
{
	if (!raw || !out || cap < 2)
		return 0;
	size_t i = 0;

	while (i < len && raw[i] != '\0' && (raw[i] == ' ' || raw[i] == '\t'))
		i++;
	size_t o = 0;

	while (i < len && raw[i] != '\0' && raw[i] != '\r' && raw[i] != '\n') {
		unsigned char ch = (unsigned char)raw[i++];

		if (isalnum(ch) || ch == '-' || ch == '_' || ch == '.') {
			if (o + 1 < cap)
				out[o++] = (char)ch;
		} else {
			break;
		}
	}
	out[o] = '\0';
	return o > 0;
}

static int parse_kb_field(const char *line, const char *prefix, unsigned long long *out_kb)
{
	size_t plen = strlen(prefix);

	if (strncmp(line, prefix, plen) != 0)
		return 0;
	const char *p = line + plen;

	while (*p == ' ' || *p == '\t')
		p++;
	if (!isdigit((unsigned char)*p))
		return 0;
	char *end = NULL;

	errno = 0;
	unsigned long long v = strtoull(p, &end, 10);

	if (end == p || errno == ERANGE)
		return 0;
	*out_kb = v;
	return 1;
}

int health_parse_meminfo(const char *text, uint64_t *out_avail_mb)
{
	if (!text || !out_avail_mb)
		return 0;
	unsigned long long avail_kb = 0, free_kb = 0, buf_kb = 0, cache_kb = 0;
	int have_avail = 0, have_free = 0;
	const char *p = text;

	while (*p) {
		const char *nl = strchr(p, '\n');
		size_t llen = nl ? (size_t)(nl - p) : strlen(p);
		char line[128];

		if (llen >= sizeof(line))
			llen = sizeof(line) - 1;
		memcpy(line, p, llen);
		line[llen] = '\0';

		if (parse_kb_field(line, "MemAvailable:", &avail_kb))
			have_avail = 1;
		else if (parse_kb_field(line, "MemFree:", &free_kb))
			have_free = 1;
		else
			(void)(parse_kb_field(line, "Buffers:", &buf_kb) ||
			       parse_kb_field(line, "Cached:", &cache_kb));

		if (!nl)
			break;
		p = nl + 1;
	}
	if (have_avail) {
		*out_avail_mb = (uint64_t)(avail_kb / 1024ull);
		return 1;
	}
	if (have_free) {
		*out_avail_mb = (uint64_t)((free_kb + buf_kb + cache_kb) / 1024ull);
		return 1;
	}
	return 0;
}

int health_parse_uptime(const char *text, uint64_t *out_s)
{
	if (!text || !out_s)
		return 0;
	while (*text == ' ' || *text == '\t')
		text++;
	if (!isdigit((unsigned char)*text))
		return 0;
	char *end = NULL;

	errno = 0;
	unsigned long long secs = strtoull(text, &end, 10);

	if (end == text || errno == ERANGE)
		return 0;
	if (*end && *end != '.' && !isspace((unsigned char)*end))
		return 0;
	*out_s = (uint64_t)secs;
	return 1;
}

static void copy_kv_line(const char *line, const char *key, char *dst, size_t cap)
{
	size_t klen = strlen(key);

	if (strncmp(line, key, klen) != 0)
		return;
	const char *v = line + klen;
	size_t n = strcspn(v, "\r\n");

	while (n > 0 && (v[n - 1] == ' ' || v[n - 1] == '\t'))
		n--;
	if (n >= cap)
		n = cap - 1;
	memcpy(dst, v, n);
	dst[n] = '\0';
}

int health_parse_ota_status(const char *text)
{
	if (!text || !*text)
		return 0;
	char running[80] = "", staged[80] = "";
	char second_loader[80] = "", loader_staged[80] = "", loader_booted[80] = "";
	const char *p = text;

	while (*p) {
		const char *nl = strchr(p, '\n');
		size_t llen = nl ? (size_t)(nl - p) : strlen(p);
		char line[160];

		if (llen >= sizeof(line))
			llen = sizeof(line) - 1;
		memcpy(line, p, llen);
		line[llen] = '\0';

		copy_kv_line(line, "running=", running, sizeof(running));
		copy_kv_line(line, "staged=", staged, sizeof(staged));
		copy_kv_line(line, "second_loader=", second_loader, sizeof(second_loader));
		copy_kv_line(line, "loader_staged=", loader_staged, sizeof(loader_staged));
		copy_kv_line(line, "loader_booted=", loader_booted, sizeof(loader_booted));

		if (!nl)
			break;
		p = nl + 1;
	}

	int has_root = staged[0] != '\0';
	int has_loader = loader_staged[0] != '\0';

	if (!has_root && !has_loader)
		return 0;
	if (has_root && strcmp(running, staged) != 0)
		return 0;
	if (has_loader && (strcmp(loader_booted, loader_staged) != 0 ||
			   strcmp(second_loader, loader_staged) != 0))
		return 0;
	return 1;
}

void health_sample_hwmon(const char *hwmon_dir, int *have_temp, double *temp_c,
			 int *have_fan, int *fan_rpm)
{
	*have_temp = 0;
	*temp_c = 0.0;
	*have_fan = 0;
	*fan_rpm = 0;
	if (!hwmon_dir || !*hwmon_dir)
		return;
	DIR *dir = opendir(hwmon_dir);

	if (!dir)
		return;
	struct dirent *de;

	while ((de = readdir(dir)) != NULL) {
		if (strncmp(de->d_name, "hwmon", 5) != 0)
			continue;
		char path[512], name[64];

		if (snprintf(path, sizeof(path), "%s/%s/name", hwmon_dir, de->d_name) >= (int)sizeof(path))
			continue;
		if (read_small_file(path, name, sizeof(name)) == 0)
			continue;
		trim_ws(name);
		if (strcmp(name, "nct7802") != 0)
			continue;

		double max_c = -1000.0;

		for (int i = 1; i <= 5; i++) {
			long fault = 0, mv = 0;

			if (snprintf(path, sizeof(path), "%s/%s/temp%d_fault",
				     hwmon_dir, de->d_name, i) < (int)sizeof(path) &&
			    read_long_file(path, &fault) && fault != 0)
				continue;
			if (snprintf(path, sizeof(path), "%s/%s/temp%d_input",
				     hwmon_dir, de->d_name, i) >= (int)sizeof(path))
				continue;
			if (!read_long_file(path, &mv))
				continue;
			if (mv < -40000l || mv > 140000l)
				continue;
			double c = (double)mv / 1000.0;

			if (!*have_temp || c > max_c) {
				max_c = c;
				*have_temp = 1;
			}
		}
		if (*have_temp)
			*temp_c = max_c;

		long rpm = 0;

		if (snprintf(path, sizeof(path), "%s/%s/fan1_input",
			     hwmon_dir, de->d_name) < (int)sizeof(path) &&
		    read_long_file(path, &rpm) && rpm >= 0 && rpm <= 100000l) {
			*have_fan = 1;
			*fan_rpm = (int)rpm;
		}
		break;
	}
	closedir(dir);
}

void health_sample_net(const char *net_dir, const char *iface,
		       int *have_mbps, int *mbps, int *have_mtu, int *mtu)
{
	*have_mbps = 0;
	*mbps = 0;
	*have_mtu = 0;
	*mtu = 0;
	if (!net_dir || !*net_dir || !iface || !*iface || strcmp(iface, ".") == 0 || strcmp(iface, "..") == 0)
		return;
	for (const char *p = iface; *p; p++) {
		unsigned char ch = (unsigned char)*p;

		if (!isalnum(ch) && ch != '-' && ch != '_' && ch != '.')
			return;
	}
	char path[512];
	long v = 0;

	if (snprintf(path, sizeof(path), "%s/%s/mtu", net_dir, iface) < (int)sizeof(path) &&
	    read_long_file(path, &v) && v > 0 && v <= 65536l) {
		*have_mtu = 1;
		*mtu = (int)v;
	}
	if (snprintf(path, sizeof(path), "%s/%s/speed", net_dir, iface) < (int)sizeof(path) &&
	    read_long_file(path, &v) && v > 0 && v <= 400000l) {
		*have_mbps = 1;
		*mbps = (int)v;
		return;
	}
	if (*have_mtu) {
		long carrier = -1;
		char state[32];

		if (snprintf(path, sizeof(path), "%s/%s/carrier", net_dir, iface) < (int)sizeof(path) &&
		    read_long_file(path, &carrier) && carrier == 0) {
			*have_mbps = 1;
			*mbps = 0;
		} else if (snprintf(path, sizeof(path), "%s/%s/operstate", net_dir, iface) < (int)sizeof(path) &&
			   read_small_file(path, state, sizeof(state)) > 0) {
			trim_ws(state);
			if (!strcmp(state, "down") || !strcmp(state, "dormant") || !strcmp(state, "notpresent")) {
				*have_mbps = 1;
				*mbps = 0;
			}
		}
	}
}

void health_sample(const struct health_paths *paths, struct sys_health *out, uint64_t now)
{
	if (!paths || !out)
		return;

	health_sample_hwmon(paths->hwmon_dir, &out->have_temp, &out->temp_c,
			    &out->have_fan, &out->fan_rpm);

	char buf[2048];
	size_t n = read_small_file(paths->meminfo_file, buf, sizeof(buf));

	out->have_mem = (n > 0) && health_parse_meminfo(buf, &out->mem_avail_mb);

	struct statvfs stv;

	if (paths->work_dir && *paths->work_dir && statvfs(paths->work_dir, &stv) == 0) {
		uint64_t bsz = stv.f_frsize ? (uint64_t)stv.f_frsize : (uint64_t)stv.f_bsize;
		uint64_t free_bytes = (uint64_t)stv.f_bavail * bsz;

		out->work_free_mb = free_bytes / (1024ull * 1024ull);
		out->have_work = 1;
	} else {
		out->have_work = 0;
		out->work_free_mb = 0;
	}

	health_sample_net(paths->net_dir, paths->net_iface,
			  &out->have_eth1_mbps, &out->eth1_mbps,
			  &out->have_eth1_mtu, &out->eth1_mtu);

	char bbuf[64];
	size_t bn = read_small_file(paths->board_file, bbuf, sizeof(bbuf));

	out->have_board = (bn > 0) && health_parse_board(bbuf, bn, out->board, sizeof(out->board));
	if (!out->have_board)
		out->board[0] = '\0';

	char ubuf[64];
	size_t un = read_small_file(paths->uptime_file, ubuf, sizeof(ubuf));

	out->have_uptime = (un > 0) && health_parse_uptime(ubuf, &out->uptime_s);
	if (!out->have_uptime)
		out->uptime_s = 0;

	out->sampled = 1;
	out->last_sample_ms = now;
}

enum health_level health_temp_level(int have_temp, double temp_c)
{
	if (!have_temp)
		return HEALTH_OK;
	if (temp_c > 85.0)
		return HEALTH_CRIT;
	if (temp_c > 75.0)
		return HEALTH_WARN;
	return HEALTH_OK;
}

enum health_level health_fan_level(int have_fan, int fan_rpm)
{
	if (have_fan && fan_rpm == 0)
		return HEALTH_CRIT;
	return HEALTH_OK;
}
