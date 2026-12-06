// SPDX-License-Identifier: MIT
/* Lightweight non-blocking cross-service event bus emitter (/tmp/w1700k-events.sock).
 * Fire-and-forget AF_UNIX SOCK_DGRAM JSON datagrams; zero overhead when sigwatch is absent. */
#ifndef W1700K_EVENT_EMIT_H
#define W1700K_EVENT_EMIT_H

#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define W1700K_EVENTS_SOCK_DEFAULT "/tmp/w1700k-events.sock"

static inline size_t w1700k_ev_append_json(char *dst, size_t cap, size_t pos, const char *s)
{
	if (!dst || pos + 2 >= cap)
		return pos;
	dst[pos++] = '"';
	for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
		if (*p == '"' || *p == '\\') {
			if (pos + 3 >= cap)
				break;
			dst[pos++] = '\\';
			dst[pos++] = (char)*p;
		} else if (*p >= 0x20 && *p != 0x7f) {
			if (pos + 2 >= cap)
				break;
			dst[pos++] = (char)*p;
		}
	}
	if (pos + 1 < cap)
		dst[pos++] = '"';
	dst[pos] = '\0';
	return pos;
}

static inline size_t w1700k_ev_append_lit(char *dst, size_t cap, size_t pos, const char *lit)
{
	if (!dst || !lit)
		return pos;
	while (*lit && pos + 1 < cap)
		dst[pos++] = *lit++;
	dst[pos] = '\0';
	return pos;
}

static inline void w1700k_event_emit_to(const char *sock_path, const char *source,
					const char *severity, const char *category,
					const char *title, const char *detail,
					int freq_mhz, int rssi_dbm)
{
	if (!sock_path || !*sock_path || !source || !*source || !title || !*title)
		return;
	struct sockaddr_un sa;
	size_t plen = strlen(sock_path);

	if (plen >= sizeof(sa.sun_path))
		return;

	char buf[512];
	size_t pos = 0;

	buf[0] = '\0';
	pos = w1700k_ev_append_lit(buf, sizeof(buf), pos, "{\"source\":");
	pos = w1700k_ev_append_json(buf, sizeof(buf), pos, source);
	pos = w1700k_ev_append_lit(buf, sizeof(buf), pos, ",\"severity\":");
	pos = w1700k_ev_append_json(buf, sizeof(buf), pos, (severity && *severity) ? severity : "info");
	pos = w1700k_ev_append_lit(buf, sizeof(buf), pos, ",\"category\":");
	pos = w1700k_ev_append_json(buf, sizeof(buf), pos, (category && *category) ? category : "FUSED");
	pos = w1700k_ev_append_lit(buf, sizeof(buf), pos, ",\"title\":");
	pos = w1700k_ev_append_json(buf, sizeof(buf), pos, title);
	pos = w1700k_ev_append_lit(buf, sizeof(buf), pos, ",\"detail\":");
	pos = w1700k_ev_append_json(buf, sizeof(buf), pos, detail ? detail : "");
	if (freq_mhz > 0) {
		char nb[32];
		int nn = snprintf(nb, sizeof(nb), ",\"freq_mhz\":%d", freq_mhz);

		if (nn > 0 && (size_t)nn < sizeof(nb))
			pos = w1700k_ev_append_lit(buf, sizeof(buf), pos, nb);
	}
	if (rssi_dbm > -128 && rssi_dbm < 30) {
		char nb[32];
		int nn = snprintf(nb, sizeof(nb), ",\"rssi\":%d", rssi_dbm);

		if (nn > 0 && (size_t)nn < sizeof(nb))
			pos = w1700k_ev_append_lit(buf, sizeof(buf), pos, nb);
	}
	pos = w1700k_ev_append_lit(buf, sizeof(buf), pos, "}");
	if (pos == 0 || buf[pos - 1] != '}')
		return;

	int fd = socket(AF_UNIX, SOCK_DGRAM, 0);

	if (fd < 0)
		return;
	(void)fcntl(fd, F_SETFL, O_NONBLOCK);
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);

	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	memcpy(sa.sun_path, sock_path, plen + 1);

	int flags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
	flags |= MSG_NOSIGNAL;
#endif
	(void)sendto(fd, buf, pos, flags, (const struct sockaddr *)&sa, (socklen_t)sizeof(sa));
	close(fd);
}

static inline void w1700k_event_emit(const char *source, const char *severity,
				     const char *category, const char *title,
				     const char *detail, int freq_mhz, int rssi_dbm)
{
	const char *p = getenv("W1700K_EVENTS_SOCK");

	if (p && !*p)
		return;
	w1700k_event_emit_to(p ? p : W1700K_EVENTS_SOCK_DEFAULT, source, severity,
			     category, title, detail, freq_mhz, rssi_dbm);
}

#endif
