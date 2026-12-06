// SPDX-License-Identifier: MIT
/*
 * Compact, strict, zero-dependency per-band dBm calibration loader & lookup.
 * Matches host/w1700k/cal.py to < 1e-12 dB across exact and nearest-rung lookups.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cal.h"

#define JPARSE_MAX_DEPTH 16

/* Measured relative LNA gain above LNA=0 (matching services/sniffer/src/main.c forced-gain
 * ladder: 0, 5.6, 11.4, 17.5, 24.3 dB below LNA=4). */
static const double k_lna_gain_db[5] = { 0.0, 6.8, 12.9, 18.7, 24.3 };

static void cal_set_err(char *err, size_t err_cap, const char *fmt, ...)
{
	va_list ap;

	if (!err || err_cap == 0u)
		return;
	va_start(ap, fmt);
	vsnprintf(err, err_cap, fmt, ap);
	va_end(ap);
}

void w1700k_cal_init(w1700k_cal_t *cal)
{
	if (!cal)
		return;
	memset(cal, 0, sizeof(*cal));
}

void w1700k_cal_free(w1700k_cal_t *cal)
{
	if (!cal)
		return;
	for (int b = 0; b < W1700K_CAL_NUM_BANDS; b++) {
		free(cal->points[b]);
		cal->points[b] = NULL;
		cal->count[b] = 0u;
	}
	cal->calibrated = 0;
	cal->version = 0;
	cal->path[0] = '\0';
}

double w1700k_cal_rung_gain_db(int lna, int lpf)
{
	if (lna < W1700K_CAL_LNA_MIN)
		lna = W1700K_CAL_LNA_MIN;
	else if (lna > W1700K_CAL_LNA_MAX)
		lna = W1700K_CAL_LNA_MAX;
	if (lpf < W1700K_CAL_LPF_MIN)
		lpf = W1700K_CAL_LPF_MIN;
	else if (lpf > W1700K_CAL_LPF_MAX)
		lpf = W1700K_CAL_LPF_MAX;
	return k_lna_gain_db[lna] + W1700K_CAL_LPF_STEP_DB * (double)lpf;
}

/* ---- Strict RFC 8259 JSON parser (bounded depth, zero dynamic regex/libs) -------------------- */

struct jparse {
	const char *buf;
	size_t len;
	size_t pos;
	char *err;
	size_t err_cap;
};

static void jp_ws(struct jparse *p)
{
	while (p->pos < p->len) {
		char c = p->buf[p->pos];

		if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
			p->pos++;
		else
			break;
	}
}

static int jp_fail(struct jparse *p, const char *msg)
{
	cal_set_err(p->err, p->err_cap, "cal.json parse error at byte %zu: %s", p->pos, msg);
	return -1;
}

static int jp_expect(struct jparse *p, char ch)
{
	jp_ws(p);
	if (p->pos >= p->len || p->buf[p->pos] != ch)
		return jp_fail(p, "unexpected token");
	p->pos++;
	return 0;
}

static int jp_is_hex(char c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/* Parse a JSON string; if out != NULL, copy up to out_cap-1 bytes (rejecting overflow if truncated
 * when exact_fit != 0). Always validates escapes and rejects unescaped control characters. */
static int jp_string(struct jparse *p, char *out, size_t out_cap, int exact_fit)
{
	jp_ws(p);
	if (p->pos >= p->len || p->buf[p->pos] != '"')
		return jp_fail(p, "expected string");
	p->pos++;
	size_t o = 0u;

	while (p->pos < p->len) {
		unsigned char c = (unsigned char)p->buf[p->pos++];

		if (c == '"') {
			if (out && out_cap > 0u)
				out[o] = '\0';
			return 0;
		}
		if (c < 0x20u)
			return jp_fail(p, "unescaped control character in string");
		char decoded = (char)c;

		if (c == '\\') {
			if (p->pos >= p->len)
				return jp_fail(p, "unterminated escape");
			char esc = p->buf[p->pos++];

			switch (esc) {
			case '"':  decoded = '"'; break;
			case '\\': decoded = '\\'; break;
			case '/':  decoded = '/'; break;
			case 'b':  decoded = '\b'; break;
			case 'f':  decoded = '\f'; break;
			case 'n':  decoded = '\n'; break;
			case 'r':  decoded = '\r'; break;
			case 't':  decoded = '\t'; break;
			case 'u':
				if (p->pos + 4u > p->len)
					return jp_fail(p, "short \\u escape");
				for (int k = 0; k < 4; k++) {
					if (!jp_is_hex(p->buf[p->pos + (size_t)k]))
						return jp_fail(p, "invalid \\u hex escape");
				}
				p->pos += 4u;
				decoded = '?';
				break;
			default:
				return jp_fail(p, "invalid escape sequence");
			}
		}
		if (out && out_cap > 0u) {
			if (o + 1u < out_cap)
				out[o++] = decoded;
			else if (exact_fit)
				return jp_fail(p, "string too long");
		}
	}
	return jp_fail(p, "unterminated string");
}

/* Parse a strict JSON number; sets *is_int = 1 iff no fraction/exponent was present. */
static int jp_number(struct jparse *p, double *out_val, int *is_int)
{
	jp_ws(p);
	size_t start = p->pos;
	int has_frac_or_exp = 0;

	if (p->pos < p->len && p->buf[p->pos] == '-')
		p->pos++;
	if (p->pos >= p->len || !isdigit((unsigned char)p->buf[p->pos]))
		return jp_fail(p, "expected number");
	if (p->buf[p->pos] == '0') {
		p->pos++;
		if (p->pos < p->len && isdigit((unsigned char)p->buf[p->pos]))
			return jp_fail(p, "leading zero in number");
	} else {
		while (p->pos < p->len && isdigit((unsigned char)p->buf[p->pos]))
			p->pos++;
	}
	if (p->pos < p->len && p->buf[p->pos] == '.') {
		has_frac_or_exp = 1;
		p->pos++;
		if (p->pos >= p->len || !isdigit((unsigned char)p->buf[p->pos]))
			return jp_fail(p, "missing fractional digits");
		while (p->pos < p->len && isdigit((unsigned char)p->buf[p->pos]))
			p->pos++;
	}
	if (p->pos < p->len && (p->buf[p->pos] == 'e' || p->buf[p->pos] == 'E')) {
		has_frac_or_exp = 1;
		p->pos++;
		if (p->pos < p->len && (p->buf[p->pos] == '+' || p->buf[p->pos] == '-'))
			p->pos++;
		if (p->pos >= p->len || !isdigit((unsigned char)p->buf[p->pos]))
			return jp_fail(p, "missing exponent digits");
		while (p->pos < p->len && isdigit((unsigned char)p->buf[p->pos]))
			p->pos++;
	}

	size_t nlen = p->pos - start;
	char nbuf[64];

	if (nlen == 0u || nlen >= sizeof(nbuf))
		return jp_fail(p, "number token too long");
	memcpy(nbuf, p->buf + start, nlen);
	nbuf[nlen] = '\0';

	errno = 0;
	char *end = NULL;
	double v = strtod(nbuf, &end);

	if (errno == ERANGE || end != nbuf + nlen || !isfinite(v))
		return jp_fail(p, "non-finite or out-of-range number");
	if (out_val)
		*out_val = v;
	if (is_int)
		*is_int = !has_frac_or_exp;
	return 0;
}

static int jp_int_exact(struct jparse *p, int *out_val)
{
	double v = 0.0;
	int is_int = 0;

	if (jp_number(p, &v, &is_int) < 0)
		return -1;
	if (!is_int || v < -1e9 || v > 1e9)
		return jp_fail(p, "expected integer");
	*out_val = (int)v;
	return 0;
}

static int jp_skip_value(struct jparse *p, int depth)
{
	if (depth > JPARSE_MAX_DEPTH)
		return jp_fail(p, "JSON nesting too deep");
	jp_ws(p);
	if (p->pos >= p->len)
		return jp_fail(p, "unexpected end of input");
	char c = p->buf[p->pos];

	if (c == '"')
		return jp_string(p, NULL, 0u, 0);
	if (c == '-' || isdigit((unsigned char)c))
		return jp_number(p, NULL, NULL);
	if (c == '{') {
		p->pos++;
		jp_ws(p);
		if (p->pos < p->len && p->buf[p->pos] == '}') {
			p->pos++;
			return 0;
		}
		for (;;) {
			if (jp_string(p, NULL, 0u, 0) < 0)
				return -1;
			if (jp_expect(p, ':') < 0)
				return -1;
			if (jp_skip_value(p, depth + 1) < 0)
				return -1;
			jp_ws(p);
			if (p->pos < p->len && p->buf[p->pos] == ',') {
				p->pos++;
				continue;
			}
			return jp_expect(p, '}');
		}
	}
	if (c == '[') {
		p->pos++;
		jp_ws(p);
		if (p->pos < p->len && p->buf[p->pos] == ']') {
			p->pos++;
			return 0;
		}
		for (;;) {
			if (jp_skip_value(p, depth + 1) < 0)
				return -1;
			jp_ws(p);
			if (p->pos < p->len && p->buf[p->pos] == ',') {
				p->pos++;
				continue;
			}
			return jp_expect(p, ']');
		}
	}
	if (p->pos + 4u <= p->len && memcmp(p->buf + p->pos, "true", 4u) == 0) {
		p->pos += 4u;
		return 0;
	}
	if (p->pos + 5u <= p->len && memcmp(p->buf + p->pos, "false", 5u) == 0) {
		p->pos += 5u;
		return 0;
	}
	if (p->pos + 4u <= p->len && memcmp(p->buf + p->pos, "null", 4u) == 0) {
		p->pos += 4u;
		return 0;
	}
	return jp_fail(p, "invalid JSON literal");
}

static int jp_parse_point(struct jparse *p, struct w1700k_cal_point *pt)
{
	if (jp_expect(p, '{') < 0)
		return -1;
	unsigned int seen = 0u;

	memset(pt, 0, sizeof(*pt));
	jp_ws(p);
	if (p->pos < p->len && p->buf[p->pos] == '}')
		return jp_fail(p, "empty calibration point");

	for (;;) {
		char key[32];

		if (jp_string(p, key, sizeof(key), 0) < 0)
			return -1;
		if (jp_expect(p, ':') < 0)
			return -1;

		if (strcmp(key, "freq_mhz") == 0) {
			if (seen & 1u)
				return jp_fail(p, "duplicate freq_mhz");
			if (jp_number(p, &pt->freq_mhz, NULL) < 0)
				return -1;
			if (!isfinite(pt->freq_mhz) ||
			    pt->freq_mhz < W1700K_CAL_FREQ_MIN_MHZ ||
			    pt->freq_mhz > W1700K_CAL_FREQ_MAX_MHZ)
				return jp_fail(p, "freq_mhz out of range");
			seen |= 1u;
		} else if (strcmp(key, "lna") == 0) {
			if (seen & 2u)
				return jp_fail(p, "duplicate lna");
			if (jp_int_exact(p, &pt->lna) < 0)
				return -1;
			if (pt->lna < W1700K_CAL_LNA_MIN || pt->lna > W1700K_CAL_LNA_MAX)
				return jp_fail(p, "lna out of range (0..4)");
			seen |= 2u;
		} else if (strcmp(key, "lpf") == 0) {
			if (seen & 4u)
				return jp_fail(p, "duplicate lpf");
			if (jp_int_exact(p, &pt->lpf) < 0)
				return -1;
			if (pt->lpf < W1700K_CAL_LPF_MIN || pt->lpf > W1700K_CAL_LPF_MAX)
				return jp_fail(p, "lpf out of range (0..9)");
			seen |= 4u;
		} else if (strcmp(key, "dbfs_to_dbm") == 0) {
			if (seen & 8u)
				return jp_fail(p, "duplicate dbfs_to_dbm");
			if (jp_number(p, &pt->dbfs_to_dbm, NULL) < 0)
				return -1;
			if (!isfinite(pt->dbfs_to_dbm) ||
			    pt->dbfs_to_dbm < W1700K_CAL_OFFSET_MIN_DB ||
			    pt->dbfs_to_dbm > W1700K_CAL_OFFSET_MAX_DB)
				return jp_fail(p, "dbfs_to_dbm out of range [-150, +50]");
			seen |= 8u;
		} else {
			if (jp_skip_value(p, 4) < 0)
				return -1;
		}

		jp_ws(p);
		if (p->pos < p->len && p->buf[p->pos] == ',') {
			p->pos++;
			continue;
		}
		if (jp_expect(p, '}') < 0)
			return -1;
		break;
	}
	if (seen != 0xfu)
		return jp_fail(p, "calibration point missing required field (freq_mhz, lna, lpf, dbfs_to_dbm)");
	return 0;
}

static int cmp_cal_point(const void *a, const void *b)
{
	const struct w1700k_cal_point *pa = a;
	const struct w1700k_cal_point *pb = b;

	if (pa->lna != pb->lna)
		return (pa->lna > pb->lna) - (pa->lna < pb->lna);
	if (pa->lpf != pb->lpf)
		return (pa->lpf > pb->lpf) - (pa->lpf < pb->lpf);
	return (pa->freq_mhz > pb->freq_mhz) - (pa->freq_mhz < pb->freq_mhz);
}

static int jp_parse_band_array(struct jparse *p, struct w1700k_cal_point **out_pts, size_t *out_cnt)
{
	if (jp_expect(p, '[') < 0)
		return -1;
	jp_ws(p);
	if (p->pos < p->len && p->buf[p->pos] == ']') {
		p->pos++;
		*out_pts = NULL;
		*out_cnt = 0u;
		return 0;
	}

	size_t cap = 16u;
	size_t cnt = 0u;
	struct w1700k_cal_point *pts = malloc(cap * sizeof(*pts));

	if (!pts) {
		cal_set_err(p->err, p->err_cap, "out of memory parsing cal.json");
		return -1;
	}

	for (;;) {
		if (cnt >= W1700K_CAL_MAX_POINTS) {
			free(pts);
			return jp_fail(p, "too many calibration points in band");
		}
		if (cnt == cap) {
			size_t ncap = cap * 2u;

			if (ncap > W1700K_CAL_MAX_POINTS)
				ncap = W1700K_CAL_MAX_POINTS;
			struct w1700k_cal_point *npts = realloc(pts, ncap * sizeof(*pts));

			if (!npts) {
				free(pts);
				cal_set_err(p->err, p->err_cap, "out of memory parsing cal.json");
				return -1;
			}
			pts = npts;
			cap = ncap;
		}
		if (jp_parse_point(p, &pts[cnt]) < 0) {
			free(pts);
			return -1;
		}
		cnt++;
		jp_ws(p);
		if (p->pos < p->len && p->buf[p->pos] == ',') {
			p->pos++;
			continue;
		}
		if (jp_expect(p, ']') < 0) {
			free(pts);
			return -1;
		}
		break;
	}

	qsort(pts, cnt, sizeof(*pts), cmp_cal_point);
	for (size_t i = 1u; i < cnt; i++) {
		if (pts[i].lna == pts[i - 1u].lna &&
		    pts[i].lpf == pts[i - 1u].lpf &&
		    fabs(pts[i].freq_mhz - pts[i - 1u].freq_mhz) < 1e-9) {
			free(pts);
			return jp_fail(p, "duplicate (lna, lpf, freq_mhz) calibration point");
		}
	}

	*out_pts = pts;
	*out_cnt = cnt;
	return 0;
}

static int jp_parse_bands(struct jparse *p, w1700k_cal_t *dst)
{
	if (jp_expect(p, '{') < 0)
		return -1;
	unsigned int seen_bands = 0u;

	jp_ws(p);
	if (p->pos < p->len && p->buf[p->pos] == '}') {
		p->pos++;
		return 0;
	}

	for (;;) {
		char key[16];

		if (jp_string(p, key, sizeof(key), 1) < 0)
			return -1;
		if (jp_expect(p, ':') < 0)
			return -1;
		if (strlen(key) != 1u || key[0] < '0' || key[0] >= '0' + W1700K_CAL_NUM_BANDS)
			return jp_fail(p, "invalid band key (expected \"0\", \"1\", or \"2\")");
		int band = key[0] - '0';

		if (seen_bands & (1u << (unsigned int)band))
			return jp_fail(p, "duplicate band key");
		seen_bands |= (1u << (unsigned int)band);

		if (jp_parse_band_array(p, &dst->points[band], &dst->count[band]) < 0)
			return -1;

		jp_ws(p);
		if (p->pos < p->len && p->buf[p->pos] == ',') {
			p->pos++;
			continue;
		}
		return jp_expect(p, '}');
	}
}

int w1700k_cal_parse(w1700k_cal_t *cal, const char *json, size_t len,
		     char *err, size_t err_cap)
{
	if (!cal) {
		cal_set_err(err, err_cap, "NULL cal pointer");
		return -1;
	}
	w1700k_cal_free(cal);

	if (!json || len == 0u) {
		cal_set_err(err, err_cap, "empty calibration JSON");
		return -1;
	}
	if (len > W1700K_CAL_MAX_FILE_BYTES) {
		cal_set_err(err, err_cap, "calibration JSON exceeds %u bytes", W1700K_CAL_MAX_FILE_BYTES);
		return -1;
	}
	if (memchr(json, '\0', len) != NULL) {
		cal_set_err(err, err_cap, "NUL byte in calibration JSON");
		return -1;
	}

	w1700k_cal_t tmp;

	w1700k_cal_init(&tmp);
	struct jparse jp = {
		.buf = json,
		.len = len,
		.pos = 0u,
		.err = err,
		.err_cap = err_cap,
	};

	if (jp_expect(&jp, '{') < 0)
		goto fail;

	int seen_version = 0;
	int seen_bands = 0;

	jp_ws(&jp);
	if (jp.pos < jp.len && jp.buf[jp.pos] == '}') {
		jp_fail(&jp, "empty calibration object");
		goto fail;
	}

	for (;;) {
		char key[32];

		if (jp_string(&jp, key, sizeof(key), 0) < 0)
			goto fail;
		if (jp_expect(&jp, ':') < 0)
			goto fail;
		if (strcmp(key, "version") == 0) {
			if (seen_version) {
				jp_fail(&jp, "duplicate version");
				goto fail;
			}
			int ver = 0;

			if (jp_int_exact(&jp, &ver) < 0)
				goto fail;
			if (ver != W1700K_CAL_VERSION) {
				cal_set_err(err, err_cap, "unsupported calibration version %d (expected %d)",
					    ver, W1700K_CAL_VERSION);
				goto fail;
			}
			tmp.version = ver;
			seen_version = 1;
		} else if (strcmp(key, "bands") == 0) {
			if (seen_bands) {
				jp_fail(&jp, "duplicate bands");
				goto fail;
			}
			if (jp_parse_bands(&jp, &tmp) < 0)
				goto fail;
			seen_bands = 1;
		} else {
			if (jp_skip_value(&jp, 2) < 0)
				goto fail;
		}

		jp_ws(&jp);
		if (jp.pos < jp.len && jp.buf[jp.pos] == ',') {
			jp.pos++;
			continue;
		}
		if (jp_expect(&jp, '}') < 0)
			goto fail;
		break;
	}

	jp_ws(&jp);
	if (jp.pos != jp.len) {
		jp_fail(&jp, "trailing data after JSON object");
		goto fail;
	}
	if (!seen_version || !seen_bands) {
		cal_set_err(err, err_cap, "cal.json missing required \"version\" or \"bands\"");
		goto fail;
	}

	size_t total_pts = 0u;

	for (int b = 0; b < W1700K_CAL_NUM_BANDS; b++)
		total_pts += tmp.count[b];
	if (total_pts == 0u) {
		cal_set_err(err, err_cap, "cal.json contains zero calibration points");
		goto fail;
	}

	tmp.calibrated = 1;
	*cal = tmp;
	return 0;

fail:
	w1700k_cal_free(&tmp);
	return -1;
}

int w1700k_cal_load_file(w1700k_cal_t *cal, const char *path,
			 char *err, size_t err_cap)
{
	if (!cal || !path || !path[0]) {
		cal_set_err(err, err_cap, "invalid calibration file path");
		return -1;
	}
	w1700k_cal_free(cal);

	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0) {
		cal_set_err(err, err_cap, "%s: %s", path, strerror(errno));
		return -1;
	}

	struct stat st;

	if (fstat(fd, &st) < 0) {
		cal_set_err(err, err_cap, "%s: stat failed: %s", path, strerror(errno));
		close(fd);
		return -1;
	}
	if (!S_ISREG(st.st_mode)) {
		cal_set_err(err, err_cap, "%s: not a regular file", path);
		close(fd);
		return -1;
	}
	if (st.st_size <= 0 || (uint64_t)st.st_size > (uint64_t)W1700K_CAL_MAX_FILE_BYTES) {
		cal_set_err(err, err_cap, "%s: size %lld out of range (1..%u bytes)",
			    path, (long long)st.st_size, W1700K_CAL_MAX_FILE_BYTES);
		close(fd);
		return -1;
	}

	size_t cap = W1700K_CAL_MAX_FILE_BYTES + 1u;
	char *buf = malloc(cap);

	if (!buf) {
		cal_set_err(err, err_cap, "out of memory reading %s", path);
		close(fd);
		return -1;
	}

	size_t total = 0u;

	while (total < cap) {
		ssize_t n = read(fd, buf + total, cap - total);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			cal_set_err(err, err_cap, "%s: read failed: %s", path, strerror(errno));
			free(buf);
			close(fd);
			return -1;
		}
		if (n == 0)
			break;
		total += (size_t)n;
	}
	close(fd);

	if (total == 0u || total > W1700K_CAL_MAX_FILE_BYTES) {
		cal_set_err(err, err_cap, "%s: file exceeds %u bytes", path, W1700K_CAL_MAX_FILE_BYTES);
		free(buf);
		return -1;
	}

	int rc = w1700k_cal_parse(cal, buf, total, err, err_cap);

	free(buf);
	if (rc == 0)
		snprintf(cal->path, sizeof(cal->path), "%s", path);
	return rc;
}

int w1700k_cal_load_paths(w1700k_cal_t *cal, const char *explicit_path,
			  const char *env_path, const char *etc_path, const char *run_path,
			  char *err, size_t err_cap)
{
	if (!cal) {
		cal_set_err(err, err_cap, "NULL cal pointer");
		return -1;
	}
	w1700k_cal_free(cal);

	/* Explicit CLI path or env var: failure is reported to the caller. */
	if (explicit_path && explicit_path[0])
		return w1700k_cal_load_file(cal, explicit_path, err, err_cap);
	if (env_path && env_path[0])
		return w1700k_cal_load_file(cal, env_path, err, err_cap);

	/* Default search paths (/etc/w1700k/cal.json -> /run/w1700k-cal.json); never touch /durable. */
	const char *defaults[2] = { etc_path, run_path };

	for (int i = 0; i < 2; i++) {
		const char *cand = defaults[i];
		struct stat st;

		if (!cand || !cand[0])
			continue;
		if (stat(cand, &st) < 0) {
			if (errno == ENOENT)
				continue;
			cal_set_err(err, err_cap, "%s: %s", cand, strerror(errno));
			return -1;
		}
		return w1700k_cal_load_file(cal, cand, err, err_cap);
	}

	/* Neither default path exists: clean uncalibrated fallback. */
	if (err && err_cap > 0u)
		err[0] = '\0';
	return 0;
}

int w1700k_cal_load_default(w1700k_cal_t *cal, const char *explicit_path,
			    char *err, size_t err_cap)
{
	return w1700k_cal_load_paths(cal, explicit_path, getenv(W1700K_CAL_ENV_PATH),
				     W1700K_CAL_ETC_PATH, W1700K_CAL_RUN_PATH, err, err_cap);
}

/* ---- Lookup & Linear Interpolation ----------------------------------------------------------- */

static int interp_rung(const struct w1700k_cal_point *pts, size_t cnt,
		       int lna, int lpf, double freq_mhz, double *out_val)
{
	size_t start = cnt;
	size_t end = 0u;

	for (size_t i = 0u; i < cnt; i++) {
		if (pts[i].lna == lna && pts[i].lpf == lpf) {
			if (start == cnt)
				start = i;
			end = i + 1u;
		} else if (start != cnt) {
			break;
		}
	}
	if (start == cnt)
		return -1;

	if (freq_mhz <= pts[start].freq_mhz) {
		*out_val = pts[start].dbfs_to_dbm;
		return 0;
	}
	if (freq_mhz >= pts[end - 1u].freq_mhz) {
		*out_val = pts[end - 1u].dbfs_to_dbm;
		return 0;
	}
	for (size_t i = start; i + 1u < end; i++) {
		if (freq_mhz >= pts[i].freq_mhz && freq_mhz <= pts[i + 1u].freq_mhz) {
			double df = pts[i + 1u].freq_mhz - pts[i].freq_mhz;

			if (df <= 0.0) {
				*out_val = pts[i].dbfs_to_dbm;
				return 0;
			}
			double t = (freq_mhz - pts[i].freq_mhz) / df;

			*out_val = pts[i].dbfs_to_dbm + t * (pts[i + 1u].dbfs_to_dbm - pts[i].dbfs_to_dbm);
			return 0;
		}
	}
	*out_val = pts[end - 1u].dbfs_to_dbm;
	return 0;
}

int w1700k_cal_lookup(const w1700k_cal_t *cal, int band, double freq_mhz,
		      int lna, int lpf, int allow_fallback,
		      double *out_offset_db, int *out_exact_rung)
{
	if (!cal || !cal->calibrated || !out_offset_db)
		return -1;
	if (band < 0 || band >= W1700K_CAL_NUM_BANDS)
		return -1;
	if (!isfinite(freq_mhz) || freq_mhz < W1700K_CAL_FREQ_MIN_MHZ || freq_mhz > W1700K_CAL_FREQ_MAX_MHZ)
		return -1;
	if (lna < W1700K_CAL_LNA_MIN || lna > W1700K_CAL_LNA_MAX ||
	    lpf < W1700K_CAL_LPF_MIN || lpf > W1700K_CAL_LPF_MAX)
		return -1;

	const struct w1700k_cal_point *pts = cal->points[band];
	size_t cnt = cal->count[band];

	if (!pts || cnt == 0u)
		return -1;

	double val = 0.0;

	if (interp_rung(pts, cnt, lna, lpf, freq_mhz, &val) == 0) {
		if (!isfinite(val))
			return -1;
		*out_offset_db = val;
		if (out_exact_rung)
			*out_exact_rung = 1;
		return 0;
	}
	if (!allow_fallback)
		return -1;

	/* Nearest calibrated rung by |delta_gain_db|, deterministic tie-breaking. */
	double target_g = w1700k_cal_rung_gain_db(lna, lpf);
	int best_lna = -1;
	int best_lpf = -1;
	double best_diff = 1e30;

	for (size_t i = 0u; i < cnt; ) {
		int rlna = pts[i].lna;
		int rlpf = pts[i].lpf;
		double g = w1700k_cal_rung_gain_db(rlna, rlpf);
		double diff = fabs(target_g - g);
		int better = 0;

		if (best_lna < 0) {
			better = 1;
		} else if (diff + 1e-12 < best_diff) {
			better = 1;
		} else if (fabs(diff - best_diff) <= 1e-12) {
			int dlna_new = abs(lna - rlna);
			int dlna_old = abs(lna - best_lna);
			int dlpf_new = abs(lpf - rlpf);
			int dlpf_old = abs(lpf - best_lpf);

			if (dlna_new < dlna_old)
				better = 1;
			else if (dlna_new == dlna_old && dlpf_new < dlpf_old)
				better = 1;
			else if (dlna_new == dlna_old && dlpf_new == dlpf_old &&
				 (rlna > best_lna || (rlna == best_lna && rlpf > best_lpf)))
				better = 1;
		}
		if (better) {
			best_lna = rlna;
			best_lpf = rlpf;
			best_diff = diff;
		}
		while (i < cnt && pts[i].lna == rlna && pts[i].lpf == rlpf)
			i++;
	}
	if (best_lna < 0)
		return -1;

	double ref_val = 0.0;

	if (interp_rung(pts, cnt, best_lna, best_lpf, freq_mhz, &ref_val) < 0)
		return -1;

	double delta_gain = target_g - w1700k_cal_rung_gain_db(best_lna, best_lpf);

	val = ref_val - delta_gain;
	if (!isfinite(val))
		return -1;
	*out_offset_db = val;
	if (out_exact_rung)
		*out_exact_rung = 0;
	return 0;
}

int w1700k_cal_dbfs_to_dbm(const w1700k_cal_t *cal, int band, double freq_mhz,
			   int lna, int lpf, double *out_offset_db)
{
	return w1700k_cal_lookup(cal, band, freq_mhz, lna, lpf, 1, out_offset_db, NULL);
}
