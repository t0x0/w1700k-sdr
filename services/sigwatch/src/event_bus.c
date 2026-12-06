// SPDX-License-Identifier: MIT
/* Cross-service Unix datagram event bus listener (/tmp/w1700k-events.sock).
 * Accepts strictly validated, bounded JSON datagrams from local W1700K services
 * (droneid, elrs, esb, radar, spectrum, sniffer, gpsd, sdr, hub) and fuses them
 * into SigWatch's alert ring and decaying threat score. */
#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "sigwatch.h"

#define BUS_DGRAM_MAX 2048u

static int is_allowed_source(const char *s)
{
	static const char *const allowed[] = {
		"droneid", "elrs", "esb", "radar", "spectrum",
		"sniffer", "gpsd", "sdr", "hub",
	};

	if (!s || !*s)
		return 0;
	for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
		if (strcmp(s, allowed[i]) == 0)
			return 1;
	}
	return 0;
}

static int is_allowed_severity(const char *s)
{
	return s && (strcmp(s, "info") == 0 || strcmp(s, "caution") == 0 || strcmp(s, "alert") == 0);
}

static int is_valid_category(const char *s)
{
	if (!s || !*s)
		return 1;
	for (const char *p = s; *p; p++) {
		if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-')
			return 0;
	}
	return 1;
}

/* ---- String-aware, depth-aware top-level JSON object scanner ---- */

static const char *bus_skip_ws(const char *p, const char *end)
{
	while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
		p++;
	return p;
}

static const char *bus_skip_str(const char *p, const char *end)
{
	if (p >= end || *p != '"')
		return NULL;
	p++;
	while (p < end) {
		if (*p == '\\') {
			if (p + 1 >= end)
				return NULL;
			p += 2;
			continue;
		}
		if (*p == '"')
			return p + 1;
		p++;
	}
	return NULL;
}

static const char *bus_skip_val(const char *p, const char *end)
{
	p = bus_skip_ws(p, end);
	if (p >= end)
		return NULL;
	if (*p == '"')
		return bus_skip_str(p, end);
	if (*p == '{' || *p == '[') {
		int depth = 0;

		while (p < end) {
			if (*p == '"') {
				p = bus_skip_str(p, end);
				if (!p)
					return NULL;
				continue;
			}
			if (*p == '{' || *p == '[') {
				depth++;
			} else if (*p == '}' || *p == ']') {
				depth--;
				if (depth == 0)
					return p + 1;
			}
			p++;
		}
		return NULL;
	}
	const char *start = p;

	while (p < end && *p != ',' && *p != '}' && *p != ']' &&
	       *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
		p++;
	return p > start ? p : NULL;
}

static int bus_decode_str(const char *vs, const char *ve, char *out, size_t cap)
{
	if (!vs || !ve || vs + 2 > ve || *vs != '"' || *(ve - 1) != '"' || cap == 0)
		return 0;
	const char *p = vs + 1;
	const char *end = ve - 1;
	size_t o = 0;

	while (p < end) {
		if (*p == '\\' && p + 1 < end) {
			p++;
			char ch = *p++;

			if (ch == 'n' || ch == 'r' || ch == 't')
				ch = ' ';
			if (o + 1 < cap && (unsigned char)ch >= 0x20 && ch != 0x7f)
				out[o++] = ch;
			continue;
		}
		if (o + 1 < cap && (unsigned char)*p >= 0x20 && *p != 0x7f)
			out[o++] = *p;
		p++;
	}
	out[o] = '\0';
	return 1;
}

static int bus_decode_int(const char *vs, const char *ve, int *out)
{
	if (!vs || !ve || vs >= ve)
		return 0;
	char tmp[24];
	size_t n = (size_t)(ve - vs);

	if (n == 0 || n >= sizeof(tmp))
		return 0;
	if (vs[0] != '-' && !isdigit((unsigned char)vs[0]))
		return 0;
	memcpy(tmp, vs, n);
	tmp[n] = '\0';
	char *ep = NULL;
	long v = strtol(tmp, &ep, 10);

	if (ep != tmp + n)
		return 0;
	*out = (int)v;
	return 1;
}

int sw_bus_parse_json(const char *json, size_t len, uint64_t ts_ms, struct sw_bus_event *out)
{
	if (!json || !out || len < 2 || len > BUS_DGRAM_MAX)
		return 0;

	const char *p = bus_skip_ws(json, json + len);
	const char *end = json + len;

	while (end > p && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n'))
		end--;
	if (p >= end || *p != '{' || *(end - 1) != '}')
		return 0;

	memset(out, 0, sizeof(*out));
	out->ts_ms = ts_ms;
	out->rssi_dbm = -128;

	int seen_source = 0, seen_severity = 0, seen_category = 0;
	int seen_title = 0, seen_detail = 0, seen_freq = 0, seen_rssi = 0;

	p++;
	int need_comma = 0;

	while (p < end) {
		p = bus_skip_ws(p, end);
		if (p >= end)
			return 0;
		if (*p == '}') {
			p = bus_skip_ws(p + 1, end);
			if (p != end)
				return 0;
			break;
		}
		if (need_comma) {
			if (*p != ',')
				return 0;
			p = bus_skip_ws(p + 1, end);
		}
		if (p >= end || *p != '"')
			return 0;
		const char *ks = p + 1;
		const char *ke = bus_skip_str(p, end);

		if (!ke || ke <= ks + 1)
			return 0;
		size_t klen = (size_t)((ke - 1) - ks);

		p = bus_skip_ws(ke, end);
		if (p >= end || *p != ':')
			return 0;
		const char *vs = bus_skip_ws(p + 1, end);
		const char *ve = bus_skip_val(vs, end);

		if (!ve)
			return 0;

		if (klen == 6 && memcmp(ks, "source", 6) == 0) {
			if (seen_source || !bus_decode_str(vs, ve, out->source, sizeof(out->source)))
				return 0;
			seen_source = 1;
		} else if (klen == 8 && memcmp(ks, "severity", 8) == 0) {
			if (seen_severity || !bus_decode_str(vs, ve, out->severity, sizeof(out->severity)))
				return 0;
			seen_severity = 1;
		} else if (klen == 8 && memcmp(ks, "category", 8) == 0) {
			if (seen_category || !bus_decode_str(vs, ve, out->category, sizeof(out->category)))
				return 0;
			seen_category = 1;
		} else if (klen == 5 && memcmp(ks, "title", 5) == 0) {
			if (seen_title || !bus_decode_str(vs, ve, out->title, sizeof(out->title)))
				return 0;
			seen_title = 1;
		} else if (klen == 6 && memcmp(ks, "detail", 6) == 0) {
			if (seen_detail || !bus_decode_str(vs, ve, out->detail, sizeof(out->detail)))
				return 0;
			seen_detail = 1;
		} else if (klen == 8 && memcmp(ks, "freq_mhz", 8) == 0) {
			int iv = 0;

			if (seen_freq || !bus_decode_int(vs, ve, &iv))
				return 0;
			if (iv > 0 && iv <= 65535)
				out->freq_mhz = (uint16_t)iv;
			seen_freq = 1;
		} else if (klen == 4 && memcmp(ks, "rssi", 4) == 0) {
			int iv = 0;

			if (seen_rssi || !bus_decode_int(vs, ve, &iv))
				return 0;
			if (iv >= -128 && iv <= 30)
				out->rssi_dbm = (int8_t)iv;
			seen_rssi = 1;
		}
		p = ve;
		need_comma = 1;
	}

	if (!seen_source || !is_allowed_source(out->source))
		return 0;
	if (!seen_severity || !is_allowed_severity(out->severity))
		return 0;
	if (!seen_title || !out->title[0])
		return 0;
	if (!is_valid_category(out->category))
		return 0;
	return 1;
}

static void *bus_thread_main(void *arg)
{
	struct sw_bus_thread *bt = arg;
	struct sockaddr_un sa;
	size_t plen = strlen(bt->sock_path);

	if (plen == 0 || plen >= sizeof(sa.sun_path))
		return NULL;

	/* Refuse to clobber a non-socket file */
	struct stat st;

	if (lstat(bt->sock_path, &st) == 0) {
		if (!S_ISSOCK(st.st_mode))
			return NULL;
		unlink(bt->sock_path);
	}

	int fd = socket(AF_UNIX, SOCK_DGRAM, 0);

	if (fd < 0)
		return NULL;
	(void)fcntl(fd, F_SETFL, O_NONBLOCK);
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);

	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	memcpy(sa.sun_path, bt->sock_path, plen + 1);

	if (bind(fd, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa)) != 0) {
		close(fd);
		return NULL;
	}
	(void)chmod(bt->sock_path, 0600);
	atomic_store(&bt->engine->bus_listening, 1);

	char buf[BUS_DGRAM_MAX + 2];

	while (!atomic_load(bt->stopping)) {
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		int pr = poll(&pfd, 1, 250);

		if (pr < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pr == 0)
			continue;

		for (;;) {
			ssize_t n = recv(fd, buf, BUS_DGRAM_MAX + 1, MSG_DONTWAIT);

			if (n <= 0) {
				if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
					break;
				break;
			}
			struct sw_bus_event ev;

			if (sw_bus_parse_json(buf, (size_t)n, sw_now_ms(), &ev)) {
				sw_engine_on_bus_event(bt->engine, &ev);
			} else {
				pthread_mutex_lock(&bt->engine->lock);
				bt->engine->st.bus_rejected++;
				pthread_mutex_unlock(&bt->engine->lock);
			}
		}
	}

	atomic_store(&bt->engine->bus_listening, 0);
	close(fd);
	unlink(bt->sock_path);
	return NULL;
}

int sw_bus_start(struct sw_bus_thread *bt, struct sw_engine *e, const char *sock_path, atomic_int *stopping)
{
	if (!bt || !e || !sock_path || !sock_path[0] || !stopping)
		return -1;
	memset(bt, 0, sizeof(*bt));
	bt->engine = e;
	snprintf(bt->sock_path, sizeof(bt->sock_path), "%s", sock_path);
	bt->stopping = stopping;
	snprintf(e->events_sock, sizeof(e->events_sock), "%s", sock_path);
	if (pthread_create(&bt->tid, NULL, bus_thread_main, bt) != 0)
		return -1;
	bt->started = 1;
	return 0;
}

void sw_bus_stop(struct sw_bus_thread *bt)
{
	if (bt && bt->started) {
		pthread_join(bt->tid, NULL);
		bt->started = 0;
	}
}
