// SPDX-License-Identifier: MIT
/*
 * Opt-in asynchronous, non-blocking HTTP webhook POST dispatcher for w1700k-sigwatchd.
 *
 * Safety invariants:
 *   - Disabled by default (empty URL -> zero sockets opened).
 *   - Strict http:// URL validation: rejects CR/LF/whitespace/control chars (no header injection),
 *     userinfo, fragments, non-http schemes, numeric/hex IP obfuscation, and link-local / cloud
 *     metadata SSRF targets (169.254.0.0/16, 0.0.0.0/8, fe80::/10, ::, metadata.google.internal)
 *     both at parse time and after DNS resolution.
 *   - Bounded non-blocking ring queue + dedicated worker thread with <= 2.5 s total socket
 *     deadline and >= 2 s per-category rate-limit cooldown so an unreachable receiver NEVER
 *     stalls the main sigwatch poll() or ingestion loops.
 *   - Sanitizes status output to "host:port" only (never leaks path, query string, or tokens).
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "sigwatch.h"

static void set_err(char *err, size_t cap, const char *msg)
{
	if (err && cap > 0)
		snprintf(err, cap, "%s", msg ? msg : "invalid webhook URL");
}

static int ipv4_is_blocked(uint32_t ip_host_order)
{
	uint8_t a = (uint8_t)((ip_host_order >> 24) & 0xffu);
	uint8_t b = (uint8_t)((ip_host_order >> 16) & 0xffu);

	if (a == 0u)			/* 0.0.0.0/8 unspecified */
		return 1;
	if (a == 169u && b == 254u)	/* 169.254.0.0/16 link-local / cloud metadata IMDS */
		return 1;
	if (a >= 224u)			/* multicast / reserved / broadcast */
		return 1;
	return 0;
}

static int ipv6_is_blocked(const struct in6_addr *in6)
{
	const uint8_t *b = in6->s6_addr;
	int all_zero = 1;

	for (int i = 0; i < 16; i++) {
		if (b[i] != 0) {
			all_zero = 0;
			break;
		}
	}
	if (all_zero)			/* :: unspecified */
		return 1;
	if (b[0] == 0xfeu && (b[1] & 0xc0u) == 0x80u)	/* fe80::/10 link-local */
		return 1;
	if (b[0] == 0xffu)		/* ff00::/8 multicast */
		return 1;
	/* IPv4-mapped ::ffff:a.b.c.d */
	int v4mapped = 1;

	for (int i = 0; i < 10; i++) {
		if (b[i] != 0) {
			v4mapped = 0;
			break;
		}
	}
	if (v4mapped && b[10] == 0xffu && b[11] == 0xffu) {
		uint32_t v4 = ((uint32_t)b[12] << 24) | ((uint32_t)b[13] << 16) |
			      ((uint32_t)b[14] << 8) | (uint32_t)b[15];

		return ipv4_is_blocked(v4);
	}
	return 0;
}

static int sockaddr_is_blocked(const struct sockaddr *sa)
{
	if (!sa)
		return 1;
	if (sa->sa_family == AF_INET) {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;

		return ipv4_is_blocked(ntohl(sin->sin_addr.s_addr));
	}
	if (sa->sa_family == AF_INET6) {
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;

		return ipv6_is_blocked(&sin6->sin6_addr);
	}
	return 1;
}

static int looks_numeric_ip_obfuscation(const char *host)
{
	/* Reject single-integer IPs (e.g. 2852039166), hex IPs (0xa9fea9fe), or
	 * non-canonical octal/short IPv4 forms (e.g. 0251.254.169.254, 169.254.43518). */
	int all_num_dot = 1;
	int all_hex_x_dot = 1;
	const char *last_dot = strrchr(host, '.');
	const char *tld = last_dot ? last_dot + 1 : host;
	int tld_all_digits = (*tld != '\0');

	for (const char *p = host; *p; p++) {
		unsigned char c = (unsigned char)*p;

		if (!isdigit(c) && c != '.')
			all_num_dot = 0;
		if (!isxdigit(c) && c != 'x' && c != 'X' && c != '.')
			all_hex_x_dot = 0;
	}
	for (const char *p = tld; *p; p++) {
		if (!isdigit((unsigned char)*p))
			tld_all_digits = 0;
	}
	if (all_num_dot || tld_all_digits)
		return 1;
	if (all_hex_x_dot && (strncasecmp(host, "0x", 2) == 0 || strstr(host, ".0x") || strstr(host, ".0X")))
		return 1;
	return 0;
}

int sw_webhook_parse_url(const char *url, struct sw_webhook_url *out, char *err, size_t err_cap)
{
	if (!out)
		return -1;
	memset(out, 0, sizeof(*out));
	if (err && err_cap > 0)
		err[0] = '\0';

	if (!url || !url[0]) {
		out->enabled = 0;
		return 0;
	}

	size_t len = strlen(url);

	if (len >= 256u) {
		set_err(err, err_cap, "webhook URL too long (max 255)");
		return -1;
	}
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)url[i];

		if (c < 0x21u || c > 0x7eu || c == '#') {
			set_err(err, err_cap, "webhook URL contains forbidden control, whitespace, or fragment characters");
			return -1;
		}
	}
	if (strncmp(url, "http://", 7) != 0) {
		set_err(err, err_cap, "webhook URL must start with http://");
		return -1;
	}

	const char *auth = url + 7;
	const char *path_start = auth;

	while (*path_start && *path_start != '/' && *path_start != '?')
		path_start++;
	size_t auth_len = (size_t)(path_start - auth);

	if (auth_len == 0u || auth_len >= 140u) {
		set_err(err, err_cap, "missing or invalid host in webhook URL");
		return -1;
	}
	if (memchr(auth, '@', auth_len) != NULL) {
		set_err(err, err_cap, "credentials/userinfo not allowed in webhook URL");
		return -1;
	}

	char host[128] = "";
	const char *port_str = NULL;
	size_t port_len = 0;
	int is_ipv6 = 0;

	if (auth[0] == '[') {
		const char *rb = memchr(auth + 1, ']', auth_len - 1u);

		if (!rb) {
			set_err(err, err_cap, "unterminated IPv6 host bracket");
			return -1;
		}
		size_t hlen = (size_t)(rb - (auth + 1));

		if (hlen == 0u || hlen >= sizeof(host)) {
			set_err(err, err_cap, "invalid IPv6 host");
			return -1;
		}
		memcpy(host, auth + 1, hlen);
		host[hlen] = '\0';
		is_ipv6 = 1;
		const char *after = rb + 1;

		if (after < path_start) {
			if (*after != ':') {
				set_err(err, err_cap, "unexpected characters after IPv6 host");
				return -1;
			}
			port_str = after + 1;
			port_len = (size_t)(path_start - port_str);
		}
		struct in6_addr in6;

		if (inet_pton(AF_INET6, host, &in6) != 1) {
			set_err(err, err_cap, "malformed IPv6 address");
			return -1;
		}
		if (ipv6_is_blocked(&in6)) {
			set_err(err, err_cap, "blocked IPv6 address (link-local/unspecified/multicast)");
			return -1;
		}
	} else {
		const char *colon = memchr(auth, ':', auth_len);
		size_t hlen = colon ? (size_t)(colon - auth) : auth_len;

		if (hlen == 0u || hlen >= sizeof(host)) {
			set_err(err, err_cap, "invalid host");
			return -1;
		}
		if (colon) {
			port_str = colon + 1;
			port_len = (size_t)(path_start - port_str);
			if (memchr(port_str, ':', port_len) != NULL) {
				set_err(err, err_cap, "invalid host:port syntax");
				return -1;
			}
		}
		memcpy(host, auth, hlen);
		host[hlen] = '\0';
		if (host[0] == '.' || host[0] == '-' || host[hlen - 1u] == '.' || host[hlen - 1u] == '-' ||
		    strstr(host, "..") != NULL) {
			set_err(err, err_cap, "invalid hostname syntax");
			return -1;
		}
		for (size_t i = 0; i < hlen; i++) {
			unsigned char c = (unsigned char)host[i];

			if (!isalnum(c) && c != '.' && c != '-') {
				set_err(err, err_cap, "invalid character in hostname");
				return -1;
			}
		}
		if (strcasecmp(host, "metadata.google.internal") == 0 ||
		    strcasecmp(host, "metadata.goog") == 0 ||
		    strcasecmp(host, "instance-data") == 0) {
			set_err(err, err_cap, "blocked metadata hostname");
			return -1;
		}
		struct in_addr in4;

		if (inet_pton(AF_INET, host, &in4) == 1) {
			if (ipv4_is_blocked(ntohl(in4.s_addr))) {
				set_err(err, err_cap, "blocked IPv4 address (link-local/metadata/unspecified)");
				return -1;
			}
		} else if (looks_numeric_ip_obfuscation(host)) {
			set_err(err, err_cap, "invalid numeric host address");
			return -1;
		}
	}

	uint16_t port = 80;

	if (port_str) {
		if (port_len == 0u || port_len > 5u) {
			set_err(err, err_cap, "invalid port");
			return -1;
		}
		unsigned long pval = 0;

		for (size_t i = 0; i < port_len; i++) {
			if (!isdigit((unsigned char)port_str[i])) {
				set_err(err, err_cap, "port must be numeric");
				return -1;
			}
			pval = pval * 10ul + (unsigned long)(port_str[i] - '0');
		}
		if (pval < 1ul || pval > 65535ul) {
			set_err(err, err_cap, "port out of range 1..65535");
			return -1;
		}
		port = (uint16_t)pval;
	}

	if (*path_start == '\0') {
		snprintf(out->path, sizeof(out->path), "/");
	} else if (*path_start == '?') {
		if (snprintf(out->path, sizeof(out->path), "/%s", path_start) >= (int)sizeof(out->path)) {
			set_err(err, err_cap, "webhook path too long");
			return -1;
		}
	} else {
		if (snprintf(out->path, sizeof(out->path), "%s", path_start) >= (int)sizeof(out->path)) {
			set_err(err, err_cap, "webhook path too long");
			return -1;
		}
	}

	snprintf(out->host, sizeof(out->host), "%s", host);
	out->is_ipv6 = is_ipv6;
	out->port = port;
	if (is_ipv6)
		snprintf(out->target, sizeof(out->target), "[%s]:%u", out->host, (unsigned)out->port);
	else
		snprintf(out->target, sizeof(out->target), "%s:%u", out->host, (unsigned)out->port);
	out->enabled = 1;
	return 0;
}

static int wait_fd_slice(int fd, short events, uint64_t deadline_ms, atomic_int *stopping)
{
	while (!stopping || !atomic_load(stopping)) {
		uint64_t now = sw_now_ms();

		if (now >= deadline_ms)
			return 0;
		uint64_t rem = deadline_ms - now;
		int wait_ms = rem > 200u ? 200 : (int)rem;
		struct pollfd pfd = { .fd = fd, .events = events };
		int r = poll(&pfd, 1, wait_ms);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r > 0) {
			if (pfd.revents & (POLLERR | POLLNVAL))
				return -1;
			return 1;
		}
	}
	return -1;
}

static int deliver_once(const struct sw_webhook_url *cfg, const struct sw_webhook_item *item,
			atomic_int *stopping)
{
	if (!cfg->enabled || !cfg->host[0])
		return -1;

	char body[512];
	struct sw_sb sb;

	sw_sb_init(&sb, body, sizeof(body));
	sw_sb_printf(&sb, "{\"ts\":%llu,\"severity\":", (unsigned long long)item->ts_ms);
	sw_sb_put_json_str(&sb, item->severity);
	sw_sb_puts(&sb, ",\"category\":");
	sw_sb_put_json_str(&sb, item->category);
	sw_sb_puts(&sb, ",\"message\":");
	sw_sb_put_json_str(&sb, item->message);
	sw_sb_printf(&sb, ",\"count\":%llu,\"source\":", (unsigned long long)item->count);
	sw_sb_put_json_str(&sb, item->source);
	sw_sb_puts(&sb, "}");
	if (sb.truncated)
		return -1;

	char host_hdr[160];

	if (cfg->is_ipv6) {
		if (cfg->port == 80)
			snprintf(host_hdr, sizeof(host_hdr), "[%s]", cfg->host);
		else
			snprintf(host_hdr, sizeof(host_hdr), "[%s]:%u", cfg->host, (unsigned)cfg->port);
	} else {
		if (cfg->port == 80)
			snprintf(host_hdr, sizeof(host_hdr), "%s", cfg->host);
		else
			snprintf(host_hdr, sizeof(host_hdr), "%s:%u", cfg->host, (unsigned)cfg->port);
	}

	char req[1200];
	int rlen = snprintf(req, sizeof(req),
			    "POST %s HTTP/1.1\r\n"
			    "Host: %s\r\n"
			    "User-Agent: w1700k-sigwatchd\r\n"
			    "Content-Type: application/json\r\n"
			    "Content-Length: %zu\r\n"
			    "Connection: close\r\n\r\n"
			    "%s",
			    cfg->path, host_hdr, sb.len, sb.buf);

	if (rlen <= 0 || (size_t)rlen >= sizeof(req))
		return -1;

	char port_s[12];

	snprintf(port_s, sizeof(port_s), "%u", (unsigned)cfg->port);
	struct addrinfo hints = { 0 };
	struct addrinfo *res = NULL;

	hints.ai_socktype = SOCK_STREAM;
	hints.ai_family = cfg->is_ipv6 ? AF_INET6 : AF_UNSPEC;
	if (getaddrinfo(cfg->host, port_s, &hints, &res) != 0 || !res)
		return -1;

	uint64_t deadline = sw_now_ms() + SW_WEBHOOK_TIMEOUT_MS;
	int fd = -1;

	for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
		if (stopping && atomic_load(stopping))
			break;
		if (sockaddr_is_blocked(ai->ai_addr))
			continue;
		int s = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);

		if (s < 0)
			continue;
		int fl = fcntl(s, F_GETFL, 0);

		if (fl >= 0)
			fcntl(s, F_SETFL, fl | O_NONBLOCK);
		int cr = connect(s, ai->ai_addr, ai->ai_addrlen);

		if (cr == 0) {
			fd = s;
			break;
		}
		if (errno == EINPROGRESS) {
			int wr = wait_fd_slice(s, POLLOUT, deadline, stopping);

			if (wr == 1) {
				int so_err = 0;
				socklen_t slen = sizeof(so_err);

				if (getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
					fd = s;
					break;
				}
			}
		}
		close(s);
		if (sw_now_ms() >= deadline)
			break;
	}
	freeaddrinfo(res);
	if (fd < 0)
		return -1;

	size_t sent = 0;

	while (sent < (size_t)rlen) {
		if (wait_fd_slice(fd, POLLOUT, deadline, stopping) != 1) {
			close(fd);
			return -1;
		}
		ssize_t w = send(fd, req + sent, (size_t)rlen - sent, MSG_NOSIGNAL);

		if (w < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
				continue;
			close(fd);
			return -1;
		}
		if (w == 0) {
			close(fd);
			return -1;
		}
		sent += (size_t)w;
	}

	/* Read HTTP status line within remaining deadline */
	char resp[256];
	size_t rused = 0;
	int ok_2xx = 0;

	while (rused + 1u < sizeof(resp)) {
		if (wait_fd_slice(fd, POLLIN, deadline, stopping) != 1)
			break;
		ssize_t n = recv(fd, resp + rused, sizeof(resp) - 1u - rused, 0);

		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		rused += (size_t)n;
		resp[rused] = '\0';
		if (strchr(resp, '\n') != NULL)
			break;
	}
	close(fd);

	if (rused >= 12 && strncmp(resp, "HTTP/1.", 7) == 0) {
		const char *sp = strchr(resp, ' ');

		if (sp) {
			int code = atoi(sp + 1);

			if (code >= 200 && code <= 299)
				ok_2xx = 1;
		}
	}
	return ok_2xx ? 0 : -1;
}

static void *webhook_worker(void *arg)
{
	struct sw_webhook *wh = arg;

	for (;;) {
		struct sw_webhook_item item;
		struct sw_webhook_url cfg;

		pthread_mutex_lock(&wh->lock);
		while (wh->q_count == 0 && !(wh->stopping && atomic_load(wh->stopping)))
			pthread_cond_wait(&wh->cond, &wh->lock);
		if (wh->stopping && atomic_load(wh->stopping)) {
			pthread_mutex_unlock(&wh->lock);
			break;
		}
		item = wh->queue[wh->q_head];
		wh->q_head = (wh->q_head + 1) % SW_WEBHOOK_QUEUE_SZ;
		wh->q_count--;
		cfg = wh->cfg;
		pthread_mutex_unlock(&wh->lock);

		if (!cfg.enabled)
			continue;

		int rc = deliver_once(&cfg, &item, wh->stopping);

		pthread_mutex_lock(&wh->lock);
		if (rc == 0)
			wh->sent++;
		else
			wh->errors++;
		pthread_mutex_unlock(&wh->lock);
	}
	return NULL;
}

void sw_webhook_init(struct sw_webhook *wh, uint64_t cooldown_ms)
{
	memset(wh, 0, sizeof(*wh));
	pthread_mutex_init(&wh->lock, NULL);
	pthread_cond_init(&wh->cond, NULL);
	wh->cooldown_ms = cooldown_ms < SW_WEBHOOK_COOLDOWN_MIN_MS ? SW_WEBHOOK_COOLDOWN_MIN_MS : cooldown_ms;
	wh->inited = 1;
}

void sw_webhook_attach(struct sw_engine *e, struct sw_webhook *wh)
{
	if (!e)
		return;
	pthread_mutex_lock(&e->lock);
	e->webhook = wh;
	e->webhook_enqueue_fn = wh ? sw_webhook_enqueue : NULL;
	e->webhook_snap_fn = wh ? sw_webhook_snapshot : NULL;
	pthread_mutex_unlock(&e->lock);
}

int sw_webhook_set_url(struct sw_webhook *wh, const char *url, char *err, size_t err_cap)
{
	struct sw_webhook_url parsed;

	if (sw_webhook_parse_url(url, &parsed, err, err_cap) != 0)
		return -1;
	pthread_mutex_lock(&wh->lock);
	wh->cfg = parsed;
	if (!parsed.enabled) {
		wh->q_head = 0;
		wh->q_count = 0;
	}
	pthread_mutex_unlock(&wh->lock);
	return 0;
}

int sw_webhook_start(struct sw_webhook *wh, atomic_int *stopping)
{
	if (!wh->inited)
		return -1;
	wh->stopping = stopping;
	if (pthread_create(&wh->tid, NULL, webhook_worker, wh) != 0)
		return -1;
	wh->started = 1;
	return 0;
}

void sw_webhook_stop(struct sw_webhook *wh)
{
	if (!wh->inited)
		return;
	if (wh->started) {
		pthread_mutex_lock(&wh->lock);
		pthread_cond_broadcast(&wh->cond);
		pthread_mutex_unlock(&wh->lock);
		pthread_join(wh->tid, NULL);
		wh->started = 0;
	}
	pthread_cond_destroy(&wh->cond);
	pthread_mutex_destroy(&wh->lock);
	wh->inited = 0;
}

void sw_webhook_enqueue(struct sw_webhook *wh, enum sw_cat cat, const char *severity,
			const char *message, uint64_t count, const char *source,
			uint64_t mono_ms, uint64_t wall_ms, int bypass_cooldown)
{
	if (!wh || !wh->inited)
		return;
	pthread_mutex_lock(&wh->lock);
	if (!wh->cfg.enabled) {
		pthread_mutex_unlock(&wh->lock);
		return;
	}
	int ci = (cat >= 0 && cat < SW_CAT_COUNT) ? (int)cat : 0;

	if (!bypass_cooldown && wh->last_cat_ms[ci] > 0u &&
	    mono_ms >= wh->last_cat_ms[ci] &&
	    mono_ms - wh->last_cat_ms[ci] < wh->cooldown_ms) {
		wh->rate_limited++;
		pthread_mutex_unlock(&wh->lock);
		return;
	}
	if (wh->q_count >= SW_WEBHOOK_QUEUE_SZ) {
		wh->dropped++;
		pthread_mutex_unlock(&wh->lock);
		return;
	}
	if (!bypass_cooldown)
		wh->last_cat_ms[ci] = mono_ms;
	int tail = (wh->q_head + wh->q_count) % SW_WEBHOOK_QUEUE_SZ;
	struct sw_webhook_item *it = &wh->queue[tail];

	it->ts_ms = wall_ms ? wall_ms : sw_wall_ms();
	snprintf(it->severity, sizeof(it->severity), "%.15s", severity && *severity ? severity : "INFO");
	snprintf(it->category, sizeof(it->category), "%.23s", sw_cat_name(cat));
	snprintf(it->message, sizeof(it->message), "%.95s", message && *message ? message : sw_cat_name(cat));
	it->count = count;
	snprintf(it->source, sizeof(it->source), "%.15s", source && *source ? source : "sigwatch");
	wh->q_count++;
	pthread_cond_signal(&wh->cond);
	pthread_mutex_unlock(&wh->lock);
}

void sw_webhook_snapshot(struct sw_webhook *wh, int *enabled, char *target, size_t target_cap,
			 uint64_t *sent, uint64_t *errors, uint64_t *dropped,
			 uint64_t *rate_limited, uint64_t *cooldown_ms)
{
	if (enabled) *enabled = 0;
	if (target && target_cap > 0) target[0] = '\0';
	if (sent) *sent = 0;
	if (errors) *errors = 0;
	if (dropped) *dropped = 0;
	if (rate_limited) *rate_limited = 0;
	if (cooldown_ms) *cooldown_ms = SW_WEBHOOK_COOLDOWN_MIN_MS;
	if (!wh || !wh->inited)
		return;
	pthread_mutex_lock(&wh->lock);
	if (enabled) *enabled = wh->cfg.enabled;
	if (target && target_cap > 0)
		snprintf(target, target_cap, "%s", wh->cfg.enabled ? wh->cfg.target : "");
	if (sent) *sent = wh->sent;
	if (errors) *errors = wh->errors;
	if (dropped) *dropped = wh->dropped;
	if (rate_limited) *rate_limited = wh->rate_limited;
	if (cooldown_ms) *cooldown_ms = wh->cooldown_ms;
	pthread_mutex_unlock(&wh->lock);
}
