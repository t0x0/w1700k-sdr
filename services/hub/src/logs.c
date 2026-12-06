// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include "logs.h"
#include "diag.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LOGS_MAX_FILE_READ   65536u
#define LOGS_MAX_TAIL_BYTES  65536u
#define LOGS_MAX_LINE_RAW    2048u
#define LOGS_MAX_LINE_RED    4096u
#define LOGS_MAX_LINES_JSON  98304u

struct lsb {
	char *buf;
	size_t cap;
	size_t len;
	int ovf;
};

static void lsb_init(struct lsb *s, char *buf, size_t cap)
{
	s->buf = buf;
	s->cap = cap;
	s->len = 0;
	s->ovf = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void lsb_putc(struct lsb *s, char ch)
{
	if (s->ovf || s->len + 1 >= s->cap) {
		s->ovf = 1;
		return;
	}
	s->buf[s->len++] = ch;
	s->buf[s->len] = '\0';
}

static void lsb_puts(struct lsb *s, const char *str)
{
	if (!str || s->ovf)
		return;
	size_t n = strlen(str);

	if (n >= s->cap - s->len) {
		s->ovf = 1;
		return;
	}
	memcpy(s->buf + s->len, str, n);
	s->len += n;
	s->buf[s->len] = '\0';
}

static void lsb_printf(struct lsb *s, const char *fmt, ...)
{
	if (s->ovf || s->len >= s->cap) {
		s->ovf = 1;
		return;
	}
	va_list ap;

	va_start(ap, fmt);
	int n = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);

	va_end(ap);
	if (n < 0 || (size_t)n >= s->cap - s->len) {
		s->ovf = 1;
		return;
	}
	s->len += (size_t)n;
}

static void lsb_jstr(struct lsb *s, const char *str)
{
	lsb_putc(s, '"');
	for (const unsigned char *p = (const unsigned char *)(str ? str : ""); *p && !s->ovf; p++) {
		if (*p == '"' || *p == '\\') {
			lsb_putc(s, '\\');
			lsb_putc(s, (char)*p);
		} else if (*p == '\n') {
			lsb_puts(s, "\\n");
		} else if (*p == '\r') {
			lsb_puts(s, "\\r");
		} else if (*p == '\t') {
			lsb_puts(s, "\\t");
		} else if (*p < 0x20 || *p == 0x7f) {
			lsb_printf(s, "\\u%04x", (unsigned)*p);
		} else {
			lsb_putc(s, (char)*p);
		}
	}
	lsb_putc(s, '"');
}

static size_t json_str_encoded_len(const char *str)
{
	size_t n = 2;

	for (const unsigned char *p = (const unsigned char *)(str ? str : ""); *p; p++) {
		if (*p == '"' || *p == '\\' || *p == '\n' || *p == '\r' || *p == '\t')
			n += 2;
		else if (*p < 0x20 || *p == 0x7f)
			n += 6;
		else
			n += 1;
	}
	return n;
}

struct log_span {
	size_t off;
	size_t len;
};

int logs_valid_service_id(const char *svc_id, int tx_enabled)
{
	static const char *const allowed[] = {
		"sniffer", "sigwatch", "gpsview", "spectrum", "radar",
		"elrs", "esb", "esb-video", "droneid", "sdr", "hub",
	};

	if (!svc_id || !*svc_id)
		return 0;
	for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
		if (strcmp(svc_id, allowed[i]) == 0)
			return 1;
	}
	if (tx_enabled && strcmp(svc_id, "tx") == 0)
		return 1;
	return 0;
}

static int parse_u64_strict(const char *s, uint64_t *out)
{
	if (!s || !isdigit((unsigned char)*s))
		return 0;
	char *end = NULL;

	errno = 0;
	unsigned long long v = strtoull(s, &end, 10);

	if (end == s || *end != '\0' || errno == ERANGE)
		return 0;
	*out = (uint64_t)v;
	return 1;
}

static int parse_i64_strict(const char *s, int64_t *out)
{
	if (!s || (!isdigit((unsigned char)*s) && *s != '-'))
		return 0;
	char *end = NULL;

	errno = 0;
	long long v = strtoll(s, &end, 10);

	if (end == s || *end != '\0' || errno == ERANGE)
		return 0;
	*out = (int64_t)v;
	return 1;
}

void logs_read_restarts(const char *logs_dir, const char *svc_id,
			int64_t now_epoch, struct svc_restart_info *out)
{
	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	if (!logs_dir || !*logs_dir || !logs_valid_service_id(svc_id, 1))
		return;

	char path[512];
	int pn = snprintf(path, sizeof(path), "%s/%s.restarts", logs_dir, svc_id);

	if (pn < 0 || (size_t)pn >= sizeof(path))
		return;

	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);

	if (fd < 0)
		return;
	struct stat st;

	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return;
	}

	char buf[1024];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);

	close(fd);
	if (n <= 0)
		return;
	buf[n] = '\0';

	int recent = 0;
	char *save = NULL;

	for (char *line = strtok_r(buf, "\r\n", &save); line; line = strtok_r(NULL, "\r\n", &save)) {
		if (strncmp(line, "count=", 6) == 0) {
			uint64_t c = 0;

			if (parse_u64_strict(line + 6, &c))
				out->restarts = c;
		} else if (strncmp(line, "last_exit=", 10) == 0) {
			int64_t ts = 0;

			if (parse_i64_strict(line + 10, &ts) && ts > 0) {
				out->last_exit = ts;
				out->have_last_exit = 1;
			}
		} else if (strncmp(line, "last_code=", 10) == 0) {
			int64_t code = 0;

			if (parse_i64_strict(line + 10, &code) && code >= -255 && code <= 255) {
				out->last_code = (int)code;
				out->have_last_code = 1;
			}
		} else if (strncmp(line, "timestamps=", 11) == 0) {
			char *tsave = NULL;

			for (char *tok = strtok_r(line + 11, ",", &tsave); tok;
			     tok = strtok_r(NULL, ",", &tsave)) {
				int64_t ts = 0;

				if (!parse_i64_strict(tok, &ts) || ts <= 0 || now_epoch <= 0)
					continue;
				if (ts <= now_epoch + 5 && (now_epoch - ts) <= LOGS_CRASH_WINDOW_S)
					recent++;
			}
		}
	}

	out->recent_restarts = recent;
	out->crash_loop = (recent >= LOGS_CRASH_THRESHOLD) ? 1 : 0;
}

static void read_bounded_file(const char *path, char *dst, size_t max_read,
			      size_t *out_len, uint64_t *out_bytes, int *out_trunc)
{
	*out_len = 0;
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);

	if (fd < 0)
		return;
	struct stat st;

	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
		close(fd);
		return;
	}
	*out_bytes += (uint64_t)st.st_size;

	int skipped = 0;

	if ((uint64_t)st.st_size > (uint64_t)max_read) {
		if (lseek(fd, st.st_size - (off_t)max_read, SEEK_SET) < 0) {
			close(fd);
			return;
		}
		skipped = 1;
		*out_trunc = 1;
	}

	size_t got = 0;

	while (got < max_read) {
		ssize_t r = read(fd, dst + got, max_read - got);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (r == 0)
			break;
		got += (size_t)r;
	}
	close(fd);

	for (size_t i = 0; i < got; i++) {
		if (dst[i] == '\0')
			dst[i] = ' ';
	}

	if (skipped && got > 0) {
		char *nl = memchr(dst, '\n', got);

		if (nl && (size_t)(nl - dst) + 1 < got) {
			size_t drop = (size_t)(nl - dst) + 1;

			got -= drop;
			memmove(dst, nl + 1, got);
		}
	}
	*out_len = got;
}

int logs_build_json(const char *logs_dir, const char *svc_id, int tx_enabled,
		    int tail_lines, int64_t now_epoch, char *out, size_t cap)
{
	if (!logs_dir || !*logs_dir || !out || cap < 384u)
		return -1;
	if (!logs_valid_service_id(svc_id, tx_enabled))
		return -1;
	if (tail_lines <= 0)
		tail_lines = LOGS_DEFAULT_TAIL;
	if (tail_lines > LOGS_MAX_TAIL)
		tail_lines = LOGS_MAX_TAIL;

	struct svc_restart_info ri;

	logs_read_restarts(logs_dir, svc_id, now_epoch, &ri);

	size_t raw_cap = LOGS_MAX_FILE_READ * 2u + 2u;
	size_t lines_cap = cap - 384u;

	if (lines_cap > LOGS_MAX_LINES_JSON)
		lines_cap = LOGS_MAX_LINES_JSON;

	char *raw = malloc(raw_cap);
	char *line_raw = malloc(LOGS_MAX_LINE_RAW);
	char *line_red = malloc(LOGS_MAX_LINE_RED);
	char *lines_buf = malloc(lines_cap);
	struct log_span *spans = malloc((size_t)tail_lines * sizeof(*spans));

	if (!raw || !line_raw || !line_red || !lines_buf || !spans) {
		free(raw);
		free(line_raw);
		free(line_red);
		free(lines_buf);
		free(spans);
		return -1;
	}

	uint64_t total_bytes = 0;
	int truncated = 0;
	size_t raw_len = 0;
	char path[512];

	/* Read previous rotated file (<svc>.log.1) first, then current (<svc>.log). */
	int pn = snprintf(path, sizeof(path), "%s/%s.log.1", logs_dir, svc_id);

	if (pn > 0 && (size_t)pn < sizeof(path)) {
		size_t n1 = 0;

		read_bounded_file(path, raw, LOGS_MAX_FILE_READ, &n1, &total_bytes, &truncated);
		raw_len = n1;
	}

	pn = snprintf(path, sizeof(path), "%s/%s.log", logs_dir, svc_id);
	if (pn > 0 && (size_t)pn < sizeof(path)) {
		size_t sep = 0;

		if (raw_len > 0 && raw[raw_len - 1] != '\n')
			sep = 1;
		size_t n2 = 0;

		read_bounded_file(path, raw + raw_len + sep, LOGS_MAX_FILE_READ,
				  &n2, &total_bytes, &truncated);
		if (n2 > 0) {
			if (sep)
				raw[raw_len] = '\n';
			raw_len += sep + n2;
		}
	}

	/* Strip a single trailing newline so we don't emit a bogus trailing empty line. */
	if (raw_len > 0 && raw[raw_len - 1] == '\n')
		raw_len--;
	if (raw_len > 0 && raw[raw_len - 1] == '\r')
		raw_len--;

	/* Locate the start of the last `tail_lines` lines (bounded to newest LOGS_MAX_TAIL_BYTES). */
	size_t start = 0;

	if (raw_len > LOGS_MAX_TAIL_BYTES) {
		size_t min_start = raw_len - LOGS_MAX_TAIL_BYTES;
		char *nl = memchr(raw + min_start, '\n', raw_len - min_start);

		start = (nl && (size_t)(nl - raw) + 1 < raw_len) ? (size_t)(nl - raw) + 1 : min_start;
		truncated = 1;
	}
	if (raw_len > start) {
		int seen = 0;

		for (size_t pos = raw_len; pos > start; pos--) {
			if (raw[pos - 1] == '\n') {
				seen++;
				if (seen == tail_lines) {
					start = pos;
					truncated = 1;
					break;
				}
			}
		}
	}

	/* Collect line spans, then budget backwards from the newest line so tight buffers
	 * or escaping expansion always keep the newest crash lines and drop the oldest. */
	int nspans = 0;

	if (raw_len > start) {
		size_t pos = start;

		while (pos <= raw_len && nspans < tail_lines) {
			char *nl = memchr(raw + pos, '\n', raw_len - pos);
			size_t end = nl ? (size_t)(nl - raw) : raw_len;
			size_t llen = end - pos;

			if (llen > 0 && raw[pos + llen - 1] == '\r')
				llen--;
			spans[nspans].off = pos;
			spans[nspans].len = llen;
			nspans++;
			if (!nl)
				break;
			pos = end + 1;
		}
	}

	int first_keep = nspans;
	int kept = 0;
	size_t used = 0;

	for (int i = nspans; i > 0; i--) {
		size_t llen = spans[i - 1].len;

		if (llen >= LOGS_MAX_LINE_RAW)
			llen = LOGS_MAX_LINE_RAW - 1u;
		memcpy(line_raw, raw + spans[i - 1].off, llen);
		line_raw[llen] = '\0';
		diag_redact_text(line_raw, line_red, LOGS_MAX_LINE_RED);

		size_t need = json_str_encoded_len(line_red) + (kept > 0 ? 1u : 0u);

		if (used + need >= lines_cap) {
			truncated = 1;
			break;
		}
		used += need;
		first_keep = i - 1;
		kept++;
	}

	struct lsb lb;
	int line_count = 0;

	lsb_init(&lb, lines_buf, lines_cap);
	for (int i = first_keep; i < nspans; i++) {
		size_t llen = spans[i].len;

		if (llen >= LOGS_MAX_LINE_RAW) {
			llen = LOGS_MAX_LINE_RAW - 1u;
			truncated = 1;
		}
		memcpy(line_raw, raw + spans[i].off, llen);
		line_raw[llen] = '\0';
		diag_redact_text(line_raw, line_red, LOGS_MAX_LINE_RED);

		if (line_count > 0)
			lsb_putc(&lb, ',');
		lsb_jstr(&lb, line_red);
		if (lb.ovf) {
			truncated = 1;
			break;
		}
		line_count++;
	}

	struct lsb o;

	lsb_init(&o, out, cap);
	lsb_puts(&o, "{\"ok\":true,\"service\":");
	lsb_jstr(&o, svc_id);
	lsb_printf(&o, ",\"redacted\":true,\"restarts\":%llu,\"recent_restarts\":%d,\"crash_loop\":%s",
		   (unsigned long long)ri.restarts, ri.recent_restarts,
		   ri.crash_loop ? "true" : "false");
	if (ri.have_last_exit)
		lsb_printf(&o, ",\"last_exit\":%lld", (long long)ri.last_exit);
	else
		lsb_puts(&o, ",\"last_exit\":null");
	if (ri.have_last_code)
		lsb_printf(&o, ",\"last_code\":%d", ri.last_code);
	else
		lsb_puts(&o, ",\"last_code\":null");
	lsb_printf(&o, ",\"tail\":%d,\"line_count\":%d,\"truncated\":%s,\"log_bytes\":%llu,\"lines\":[",
		   tail_lines, line_count, truncated ? "true" : "false",
		   (unsigned long long)total_bytes);
	lsb_puts(&o, lb.buf);
	lsb_puts(&o, "]}\n");

	free(raw);
	free(line_raw);
	free(line_red);
	free(lines_buf);
	free(spans);

	return o.ovf ? -1 : (int)o.len;
}
