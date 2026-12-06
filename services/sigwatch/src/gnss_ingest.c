// SPDX-License-Identifier: MIT
/* Non-blocking HTTP SSE client for w1700k-gpsd /events -> SigWatch GNSS fusion.
 * Subscribes to http://127.0.0.1:57019/events (or --gps-url), auto-reconnects
 * with bounded backoff when gpsd is absent, and never blocks sigwatch. */
#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "sigwatch.h"

#define GNSS_BUF_CAP 65536u
#define GNSS_READ_CHUNK 4096u

/* ---- Scoped minimal JSON extractor (bounded, string-aware, zero recursion) ---- */

static const char *skip_ws(const char *p, const char *end)
{
	while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
		p++;
	return p;
}

static const char *skip_json_string(const char *p, const char *end)
{
	if (p >= end || *p != '"')
		return p;
	p++;
	while (p < end) {
		if (*p == '\\' && p + 1 < end) {
			p += 2;
			continue;
		}
		if (*p == '"')
			return p + 1;
		p++;
	}
	return end;
}

static const char *skip_json_value(const char *p, const char *end)
{
	p = skip_ws(p, end);
	if (p >= end)
		return end;
	if (*p == '"')
		return skip_json_string(p, end);
	if (*p == '{' || *p == '[') {
		int depth = 0;

		while (p < end) {
			if (*p == '"') {
				p = skip_json_string(p, end);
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
		return end;
	}
	while (p < end && *p != ',' && *p != '}' && *p != ']' &&
	       *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
		p++;
	return p;
}

/* Locate a top-level key directly inside object [obj_s, obj_e) (must start at '{'). */
static int obj_find_val(const char *obj_s, const char *obj_e, const char *key,
			const char **val_s, const char **val_e)
{
	if (!obj_s || !obj_e || obj_s >= obj_e || *obj_s != '{')
		return 0;
	size_t klen = strlen(key);
	const char *p = obj_s + 1;

	while (p < obj_e) {
		p = skip_ws(p, obj_e);
		if (p >= obj_e || *p == '}')
			break;
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p != '"')
			break;
		const char *ks = p + 1;
		const char *ke = skip_json_string(p, obj_e);

		if (ke <= ks || *(ke - 1) != '"')
			break;
		size_t cur_len = (size_t)((ke - 1) - ks);

		p = skip_ws(ke, obj_e);
		if (p >= obj_e || *p != ':')
			break;
		p = skip_ws(p + 1, obj_e);
		const char *vs = p;
		const char *ve = skip_json_value(vs, obj_e);

		if (cur_len == klen && memcmp(ks, key, klen) == 0) {
			*val_s = vs;
			*val_e = ve;
			return 1;
		}
		p = ve;
	}
	return 0;
}

static int val_to_str(const char *vs, const char *ve, char *out, size_t cap)
{
	if (!vs || vs >= ve || *vs != '"' || cap == 0)
		return 0;
	const char *p = vs + 1;
	size_t o = 0;

	while (p < ve && *p != '"') {
		if (*p == '\\' && p + 1 < ve) {
			p++;
			char ch = *p++;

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

static int val_to_bool(const char *vs, const char *ve, int *out)
{
	if (!vs || vs >= ve)
		return 0;
	size_t n = (size_t)(ve - vs);

	if (n == 4 && memcmp(vs, "true", 4) == 0) {
		*out = 1;
		return 1;
	}
	if (n == 5 && memcmp(vs, "false", 5) == 0) {
		*out = 0;
		return 1;
	}
	return 0;
}

static int val_to_double(const char *vs, const char *ve, double *out)
{
	if (!vs || vs >= ve)
		return 0;
	char tmp[48];
	size_t n = (size_t)(ve - vs);

	if (n == 0 || n >= sizeof(tmp))
		return 0;
	memcpy(tmp, vs, n);
	tmp[n] = '\0';
	char *ep = NULL;
	double v = strtod(tmp, &ep);

	if (ep == tmp)
		return 0;
	*out = v;
	return 1;
}

static int val_to_i64(const char *vs, const char *ve, int64_t *out)
{
	if (!vs || vs >= ve)
		return 0;
	char tmp[32];
	size_t n = (size_t)(ve - vs);

	if (n == 0 || n >= sizeof(tmp))
		return 0;
	memcpy(tmp, vs, n);
	tmp[n] = '\0';
	char *ep = NULL;
	long long v = strtoll(tmp, &ep, 10);

	if (ep == tmp)
		return 0;
	*out = (int64_t)v;
	return 1;
}

static int parse_utc_hms(const char *s)
{
	if (!s || strlen(s) < 8)
		return -1;
	if (!isdigit((unsigned char)s[0]) || !isdigit((unsigned char)s[1]) || s[2] != ':' ||
	    !isdigit((unsigned char)s[3]) || !isdigit((unsigned char)s[4]) || s[5] != ':' ||
	    !isdigit((unsigned char)s[6]) || !isdigit((unsigned char)s[7]))
		return -1;
	int hh = (s[0] - '0') * 10 + (s[1] - '0');
	int mm = (s[3] - '0') * 10 + (s[4] - '0');
	int ss = (s[6] - '0') * 10 + (s[7] - '0');

	if (hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 60)
		return -1;
	return hh * 3600 + mm * 60 + (ss > 59 ? 59 : ss);
}

int sw_gnss_parse_sse_json(const char *json, uint64_t ts_ms, struct sw_gnss_sample *out)
{
	if (!json || !out)
		return 0;
	memset(out, 0, sizeof(*out));
	out->ts_ms = ts_ms;
	out->utc_sec_of_day = -1;

	const char *end = json + strlen(json);
	const char *root_s = skip_ws(json, end);

	if (root_s >= end || *root_s != '{')
		return 0;
	const char *root_e = skip_json_value(root_s, end);
	const char *vs, *ve;
	int found_any = 0;

	/* 1. fix object */
	if (obj_find_val(root_s, root_e, "fix", &vs, &ve) && *vs == '{') {
		const char *fs, *fe;
		int64_t iv;
		double dv;
		char tbuf[24];

		found_any = 1;
		if (obj_find_val(vs, ve, "valid", &fs, &fe))
			val_to_bool(fs, fe, &out->fix_valid);
		if (obj_find_val(vs, ve, "dims", &fs, &fe) && val_to_i64(fs, fe, &iv))
			out->fix_dims = (int)iv;
		if (obj_find_val(vs, ve, "lat", &fs, &fe) && val_to_double(fs, fe, &dv))
			out->lat = dv;
		if (obj_find_val(vs, ve, "lon", &fs, &fe) && val_to_double(fs, fe, &dv))
			out->lon = dv;
		if (obj_find_val(vs, ve, "alt_msl", &fs, &fe) && val_to_double(fs, fe, &dv))
			out->alt_m = dv;
		else if (obj_find_val(vs, ve, "alt_m", &fs, &fe) && val_to_double(fs, fe, &dv))
			out->alt_m = dv;
		if (obj_find_val(vs, ve, "have_clock_off", &fs, &fe))
			val_to_bool(fs, fe, &out->has_clock_off);
		if (obj_find_val(vs, ve, "clock_off_ms", &fs, &fe) && val_to_i64(fs, fe, &iv)) {
			out->clock_off_ms = iv;
			if (!obj_find_val(vs, ve, "have_clock_off", &fs, &fe))
				out->has_clock_off = 1;
		}
		if (obj_find_val(vs, ve, "utc_time", &fs, &fe) && val_to_str(fs, fe, tbuf, sizeof(tbuf)))
			out->utc_sec_of_day = parse_utc_hms(tbuf);
	}

	/* 2. rf object (status, agc, jam) */
	if (obj_find_val(root_s, root_e, "rf", &vs, &ve) && *vs == '{') {
		const char *rs, *re;
		const char *as, *ae;
		int64_t iv;
		double dv;

		found_any = 1;
		if (obj_find_val(vs, ve, "status", &rs, &re))
			val_to_str(rs, re, out->rf_status, sizeof(out->rf_status));
		if (obj_find_val(vs, ve, "agc", &as, &ae) && *as == '{') {
			if (obj_find_val(as, ae, "valid", &rs, &re))
				val_to_bool(rs, re, &out->agc_valid);
			if (obj_find_val(as, ae, "agc_db", &rs, &re) && val_to_double(rs, re, &dv)) {
				out->has_agc_db = 1;
				out->agc_db = dv;
				out->agc_valid = 1;
			}
			if (obj_find_val(as, ae, "avg", &rs, &re) && val_to_i64(rs, re, &iv))
				out->agc_avg = (int)iv;
			if (obj_find_val(as, ae, "lna", &rs, &re) && val_to_i64(rs, re, &iv))
				out->agc_lna = (int)iv;
			if (obj_find_val(as, ae, "pga", &rs, &re) && val_to_i64(rs, re, &iv))
				out->agc_pga = (int)iv;
			if (obj_find_val(as, ae, "lock", &rs, &re) && val_to_i64(rs, re, &iv))
				out->agc_lock = (int)iv;
		}
		if (obj_find_val(vs, ve, "jam", &as, &ae) && *as == '{') {
			if (obj_find_val(as, ae, "scanning", &rs, &re))
				val_to_bool(rs, re, &out->jam_scanning);
			if (obj_find_val(as, ae, "sweeps_done", &rs, &re) && val_to_i64(rs, re, &iv))
				out->jam_sweeps_done = (int)iv;
			if (obj_find_val(as, ae, "peak_db", &rs, &re) && val_to_double(rs, re, &dv))
				out->jam_peak_db = dv;
			if (obj_find_val(as, ae, "peak_mhz", &rs, &re) && val_to_double(rs, re, &dv))
				out->jam_peak_mhz = dv;
		}
	}

	/* 3. sats_summary object */
	int have_summary = 0;

	if (obj_find_val(root_s, root_e, "sats_summary", &vs, &ve) && *vs == '{') {
		const char *ss, *se;
		int64_t iv;

		found_any = 1;
		have_summary = 1;
		if (obj_find_val(vs, ve, "used", &ss, &se) && val_to_i64(ss, se, &iv))
			out->sats_used = (int)iv;
		if (obj_find_val(vs, ve, "tracked", &ss, &se) && val_to_i64(ss, se, &iv))
			out->sats_tracked = (int)iv;
		if (obj_find_val(vs, ve, "max_snr", &ss, &se) && val_to_i64(ss, se, &iv))
			out->max_snr = (int)iv;
		if (obj_find_val(vs, ve, "by_const", &ss, &se) && *ss == '{') {
			static const char *const cs[5] = { "GP", "GL", "GA", "GB", "GQ" };

			for (int i = 0; i < 5; i++) {
				const char *as, *ae;

				if (obj_find_val(ss, se, cs[i], &as, &ae) && *as == '[') {
					const char *p = skip_ws(as + 1, ae);
					int64_t u = 0, tr = 0;
					const char *ne = skip_json_value(p, ae);

					val_to_i64(p, ne, &u);
					p = skip_ws(ne, ae);
					if (p < ae && *p == ',') {
						p = skip_ws(p + 1, ae);
						ne = skip_json_value(p, ae);
						val_to_i64(p, ne, &tr);
					}
					if (u > 0 || tr > 0)
						out->n_const_active++;
				}
			}
		}
	}

	/* 4. sats array */
	if (obj_find_val(root_s, root_e, "sats", &vs, &ve) && *vs == '[') {
		const char *p = vs + 1;
		double snr_sum = 0.0;
		int snr_cnt = 0;
		int used_cnt = 0;
		int max_snr = 0;

		found_any = 1;
		while (p < ve && out->n_sats < SW_GNSS_MAX_SATS) {
			p = skip_ws(p, ve);
			if (p >= ve || *p == ']')
				break;
			if (*p == ',') {
				p++;
				continue;
			}
			if (*p != '{')
				break;
			const char *es = p;
			const char *ee = skip_json_value(es, ve);
			const char *fs, *fe;
			int64_t el = 0, snr = 0;
			int used = 0;

			if (obj_find_val(es, ee, "el", &fs, &fe))
				val_to_i64(fs, fe, &el);
			if (obj_find_val(es, ee, "snr", &fs, &fe))
				val_to_i64(fs, fe, &snr);
			if (obj_find_val(es, ee, "used", &fs, &fe))
				val_to_bool(fs, fe, &used);

			out->sats[out->n_sats].el = (int)el;
			out->sats[out->n_sats].snr = (int)snr;
			out->sats[out->n_sats].used = (uint8_t)(used ? 1 : 0);
			out->n_sats++;

			if (snr > 0) {
				snr_sum += (double)snr;
				snr_cnt++;
				if ((int)snr > max_snr)
					max_snr = (int)snr;
			}
			if (used)
				used_cnt++;
			p = ee;
		}
		if (snr_cnt > 0)
			out->mean_cn0 = snr_sum / (double)snr_cnt;
		if (!have_summary) {
			out->sats_tracked = snr_cnt;
			out->sats_used = used_cnt;
			out->max_snr = max_snr;
		}
	}

	return found_any;
}

/* ---- Non-blocking HTTP SSE client thread ---- */

static int parse_http_url(const char *url, char *host, size_t host_cap,
			  char *port, size_t port_cap, char *path, size_t path_cap)
{
	if (!url)
		return -1;
	const char *p = url;

	if (strncmp(p, "http://", 7) == 0)
		p += 7;
	else
		return -1;

	const char *slash = strchr(p, '/');
	const char *hp_end = slash ? slash : (p + strlen(p));
	const char *colon = memchr(p, ':', (size_t)(hp_end - p));

	if (colon) {
		size_t hlen = (size_t)(colon - p);
		size_t plen = (size_t)(hp_end - (colon + 1));

		if (hlen == 0 || hlen >= host_cap || plen == 0 || plen >= port_cap)
			return -1;
		memcpy(host, p, hlen);
		host[hlen] = '\0';
		memcpy(port, colon + 1, plen);
		port[plen] = '\0';
	} else {
		size_t hlen = (size_t)(hp_end - p);

		if (hlen == 0 || hlen >= host_cap)
			return -1;
		memcpy(host, p, hlen);
		host[hlen] = '\0';
		snprintf(port, port_cap, "80");
	}
	if (slash)
		snprintf(path, path_cap, "%s", slash);
	else
		snprintf(path, path_cap, "/events");
	return 0;
}

static int connect_nonblock(const char *host, const char *port, atomic_int *stopping)
{
	struct addrinfo hints;
	struct addrinfo *res = NULL;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(host, port, &hints, &res) != 0 || !res)
		return -1;

	int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);

	if (fd < 0) {
		freeaddrinfo(res);
		return -1;
	}
	int fl = fcntl(fd, F_GETFL, 0);

	if (fl >= 0)
		(void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);

	int rc = connect(fd, res->ai_addr, res->ai_addrlen);

	freeaddrinfo(res);
	if (rc == 0)
		return fd;
	if (errno != EINPROGRESS) {
		close(fd);
		return -1;
	}

	uint64_t deadline = sw_now_ms() + 3000u;

	while (!atomic_load(stopping)) {
		struct pollfd pfd = { .fd = fd, .events = POLLOUT };
		int pr = poll(&pfd, 1, 200);

		if (pr > 0) {
			int err = 0;
			socklen_t elen = sizeof(err);

			if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0)
				return fd;
			close(fd);
			return -1;
		}
		if (pr < 0 && errno != EINTR) {
			close(fd);
			return -1;
		}
		if (sw_now_ms() >= deadline) {
			close(fd);
			return -1;
		}
	}
	close(fd);
	return -1;
}

static void sleep_interruptible(int ms, atomic_int *stopping)
{
	int left = ms;

	while (left > 0 && !atomic_load(stopping)) {
		int step = left > 200 ? 200 : left;
		struct timespec ts = { .tv_sec = step / 1000, .tv_nsec = (long)(step % 1000) * 1000000L };

		nanosleep(&ts, NULL);
		left -= step;
	}
}

static void *gnss_thread_main(void *arg)
{
	struct sw_gnss_thread *gt = arg;
	char host[64], port[16], path[96];

	if (parse_http_url(gt->url, host, sizeof(host), port, sizeof(port), path, sizeof(path)) != 0)
		return NULL;

	char *buf = malloc(GNSS_BUF_CAP);

	if (!buf)
		return NULL;

	int backoff_ms = 500;

	while (!atomic_load(gt->stopping)) {
		int fd = connect_nonblock(host, port, gt->stopping);

		if (fd < 0) {
			atomic_store(&gt->engine->gnss_connected, 0);
			sleep_interruptible(backoff_ms, gt->stopping);
			if (backoff_ms < 5000)
				backoff_ms = backoff_ms * 2 > 5000 ? 5000 : backoff_ms * 2;
			continue;
		}

		char req[256];
		int rlen = snprintf(req, sizeof(req),
				    "GET %s HTTP/1.1\r\nHost: %s:%s\r\n"
				    "Accept: text/event-stream\r\nConnection: keep-alive\r\n\r\n",
				    path, host, port);

		if (rlen <= 0 || (size_t)rlen >= sizeof(req)) {
			close(fd);
			break;
		}

		size_t sent = 0;
		int send_ok = 1;

		while (sent < (size_t)rlen && !atomic_load(gt->stopping)) {
			struct pollfd pfd = { .fd = fd, .events = POLLOUT };
			int pr = poll(&pfd, 1, 250);

			if (pr < 0 && errno != EINTR) {
				send_ok = 0;
				break;
			}
			if (pr == 0)
				continue;
			ssize_t w = send(fd, req + sent, (size_t)rlen - sent, MSG_NOSIGNAL);

			if (w <= 0) {
				if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
					continue;
				send_ok = 0;
				break;
			}
			sent += (size_t)w;
		}
		if (!send_ok) {
			close(fd);
			atomic_store(&gt->engine->gnss_connected, 0);
			sleep_interruptible(backoff_ms, gt->stopping);
			continue;
		}

		size_t blen = 0;
		int hdr_done = 0;

		while (!atomic_load(gt->stopping)) {
			struct pollfd pfd = { .fd = fd, .events = POLLIN };
			int pr = poll(&pfd, 1, 250);

			if (pr < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			if (pr == 0)
				continue;
			if ((pfd.revents & (POLLERR | POLLNVAL)) ||
			    ((pfd.revents & POLLHUP) && !(pfd.revents & POLLIN)))
				break;

			if (blen + 1 >= GNSS_BUF_CAP)
				blen = 0;
			size_t room = GNSS_BUF_CAP - 1 - blen;

			if (room > GNSS_READ_CHUNK)
				room = GNSS_READ_CHUNK;
			ssize_t g = recv(fd, buf + blen, room, 0);

			if (g <= 0) {
				if (g < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
					continue;
				break;
			}
			blen += (size_t)g;
			buf[blen] = '\0';

			if (!hdr_done) {
				char *he = strstr(buf, "\r\n\r\n");

				if (!he) {
					if (blen > 4096)
						break;
					continue;
				}
				if (blen < 13 || strncmp(buf, "HTTP/1.", 7) != 0 ||
				    (buf[7] != '0' && buf[7] != '1') ||
				    strncmp(buf + 8, " 200", 4) != 0 ||
				    (buf[12] != ' ' && buf[12] != '\r' && buf[12] != '\n'))
					break;
				hdr_done = 1;
				backoff_ms = 500;
				atomic_store(&gt->engine->gnss_connected, 1);
				size_t rem = blen - (size_t)((he + 4) - buf);

				memmove(buf, he + 4, rem);
				blen = rem;
				buf[blen] = '\0';
			}

			char *nl;

			while ((nl = memchr(buf, '\n', blen)) != NULL) {
				*nl = '\0';
				if (nl > buf && *(nl - 1) == '\r')
					*(nl - 1) = '\0';
				if (strncmp(buf, "data:", 5) == 0) {
					const char *payload = buf + 5;

					while (*payload == ' ' || *payload == '\t')
						payload++;
					struct sw_gnss_sample smp;

					if (sw_gnss_parse_sse_json(payload, sw_now_ms(), &smp))
						sw_engine_on_gnss(gt->engine, &smp);
				}
				size_t consumed = (size_t)((nl + 1) - buf);

				memmove(buf, nl + 1, blen - consumed);
				blen -= consumed;
				buf[blen] = '\0';
			}
		}

		close(fd);
		atomic_store(&gt->engine->gnss_connected, 0);
		if (!atomic_load(gt->stopping)) {
			sleep_interruptible(backoff_ms, gt->stopping);
			if (backoff_ms < 5000)
				backoff_ms = backoff_ms * 2 > 5000 ? 5000 : backoff_ms * 2;
		}
	}

	free(buf);
	atomic_store(&gt->engine->gnss_connected, 0);
	return NULL;
}

int sw_gnss_start(struct sw_gnss_thread *gt, struct sw_engine *e, const char *url, atomic_int *stopping)
{
	if (!gt || !e || !url || !url[0] || !stopping)
		return -1;
	memset(gt, 0, sizeof(*gt));
	gt->engine = e;
	snprintf(gt->url, sizeof(gt->url), "%s", url);
	gt->stopping = stopping;
	snprintf(e->gps_url, sizeof(e->gps_url), "%s", url);
	if (pthread_create(&gt->tid, NULL, gnss_thread_main, gt) != 0)
		return -1;
	gt->started = 1;
	return 0;
}

void sw_gnss_stop(struct sw_gnss_thread *gt)
{
	if (gt && gt->started) {
		pthread_join(gt->tid, NULL);
		gt->started = 0;
	}
}
