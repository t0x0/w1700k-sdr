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

static int bus_get_str(const char *json, const char *key, char *out, size_t cap)
{
	char pat[32];

	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(json, pat);

	if (!p)
		return 0;
	p += strlen(pat);
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != ':')
		return 0;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != '"')
		return 0;
	p++;
	size_t o = 0;

	while (*p && *p != '"') {
		if (*p == '\\' && p[1]) {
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
	if (*p != '"')
		return 0;
	out[o] = '\0';
	return 1;
}

static int bus_get_int(const char *json, const char *key, int *out)
{
	char pat[32];

	snprintf(pat, sizeof(pat), "\"%s\"", key);
	const char *p = strstr(json, pat);

	if (!p)
		return 0;
	p += strlen(pat);
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != ':')
		return 0;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	char *ep = NULL;
	long v = strtol(p, &ep, 10);

	if (ep == p)
		return 0;
	*out = (int)v;
	return 1;
}

int sw_bus_parse_json(const char *json, size_t len, uint64_t ts_ms, struct sw_bus_event *out)
{
	if (!json || !out || len < 2 || len > BUS_DGRAM_MAX)
		return 0;

	/* Copy into bounded local null-terminated buffer to guard against non-terminated input */
	char buf[BUS_DGRAM_MAX + 1];

	memcpy(buf, json, len);
	buf[len] = '\0';

	const char *s = buf;

	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
		s++;
	const char *e = buf + len;

	while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n'))
		e--;
	if (*s != '{' || e <= s || e[-1] != '}')
		return 0;

	memset(out, 0, sizeof(*out));
	out->ts_ms = ts_ms;
	out->rssi_dbm = -128;

	if (!bus_get_str(s, "source", out->source, sizeof(out->source)) ||
	    !is_allowed_source(out->source))
		return 0;
	if (!bus_get_str(s, "severity", out->severity, sizeof(out->severity)) ||
	    !is_allowed_severity(out->severity))
		return 0;
	if (!bus_get_str(s, "title", out->title, sizeof(out->title)) || !out->title[0])
		return 0;
	(void)bus_get_str(s, "category", out->category, sizeof(out->category));
	if (!is_valid_category(out->category))
		return 0;
	(void)bus_get_str(s, "detail", out->detail, sizeof(out->detail));

	int iv = 0;

	if (bus_get_int(s, "freq_mhz", &iv) && iv > 0 && iv <= 65535)
		out->freq_mhz = (uint16_t)iv;
	if (bus_get_int(s, "rssi", &iv) && iv >= -128 && iv <= 30)
		out->rssi_dbm = (int8_t)iv;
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
