// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include "diag.h"
#include "health.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <unistd.h>

#if defined(__clang__)
#define DIAG_SMALL __attribute__((minsize, noinline))
#elif defined(__GNUC__)
#define DIAG_SMALL __attribute__((optimize("Os"), noinline))
#else
#define DIAG_SMALL
#endif

struct sb {
	char *buf;
	size_t cap;
	size_t len;
	int ovf;
};

DIAG_SMALL
static void sb_putc(struct sb *s, char ch)
{
	if (s->ovf || s->len + 1 >= s->cap) {
		s->ovf = 1;
		return;
	}
	s->buf[s->len++] = ch;
	s->buf[s->len] = '\0';
}

DIAG_SMALL
static void sb_puts(struct sb *s, const char *str)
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

DIAG_SMALL
static void sb_printf(struct sb *s, const char *fmt, ...)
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

DIAG_SMALL
static void sb_jstr(struct sb *s, const char *str)
{
	sb_putc(s, '"');
	for (const unsigned char *p = (const unsigned char *)(str ? str : ""); *p && !s->ovf; p++) {
		if (*p == '"' || *p == '\\') {
			sb_putc(s, '\\');
			sb_putc(s, (char)*p);
		} else if (*p == '\n') {
			sb_puts(s, "\\n");
		} else if (*p == '\r') {
			sb_puts(s, "\\r");
		} else if (*p == '\t') {
			sb_puts(s, "\\t");
		} else if (*p < 0x20) {
			sb_printf(s, "\\u%04x", *p);
		} else {
			sb_putc(s, (char)*p);
		}
	}
	sb_putc(s, '"');
}

DIAG_SMALL
static void sb_jkv_str(struct sb *s, const char *pre, const char *val, int null_if_empty)
{
	sb_puts(s, pre);
	if (null_if_empty && (!val || !*val))
		sb_puts(s, "null");
	else
		sb_jstr(s, val);
}

DIAG_SMALL
static void sb_jkv_l(struct sb *s, const char *pre, long val, int valid)
{
	sb_puts(s, pre);
	if (valid)
		sb_printf(s, "%ld", val);
	else
		sb_puts(s, "null");
}

/* ---- Strict redaction engine ----------------------------------------------------------------- */

DIAG_SMALL
static int match_mac(const char *p, size_t *consumed)
{
	if (!isxdigit((unsigned char)p[0]) || !isxdigit((unsigned char)p[1]))
		return 0;
	char sep = p[2];

	if (sep != ':' && sep != '-')
		return 0;
	for (int i = 1; i < 6; i++) {
		size_t o = (size_t)i * 3u;

		if (!isxdigit((unsigned char)p[o]) || !isxdigit((unsigned char)p[o + 1]) ||
		    (i < 5 && p[o + 2] != sep))
			return 0;
	}
	if (isxdigit((unsigned char)p[17]) || p[17] == sep)
		return 0;
	*consumed = 17;
	return 1;
}

DIAG_SMALL
static int match_ipv4(const char *p, size_t *consumed)
{
	const char *q = p;

	for (int part = 0; part < 4; part++) {
		unsigned int val = 0;
		int d = 0;

		while (isdigit((unsigned char)*q) && d < 4) {
			val = val * 10u + (unsigned int)(*q++ - '0');
			d++;
		}
		if (d == 0 || d > 3 || val > 255u || (part < 3 && *q++ != '.'))
			return 0;
	}
	if (isdigit((unsigned char)*q) || *q == '.')
		return 0;
	*consumed = (size_t)(q - p);
	return 1;
}

DIAG_SMALL
static int match_serial(const char *p, const char **pref_out, size_t *consumed)
{
	static const char *const prefs[3] = { "W1700K", "W1701K", "XR1710G" };

	for (int i = 0; i < 3; i++) {
		size_t pl = strlen(prefs[i]), t = 0;

		if (strncasecmp(p, prefs[i], pl) != 0)
			continue;
		while (isalnum((unsigned char)p[pl + t]))
			t++;
		if (t >= 6) {
			*pref_out = prefs[i];
			*consumed = pl + t;
			return 1;
		}
	}
	return 0;
}

DIAG_SMALL
static int match_secret_kv(const char *p, size_t *ksep, size_t *tot, int *qval)
{
	static const char *const keys[] = {
		"passphrase", "private_key", "wifi_pass", "password", "auth_key",
		"wpa_psk", "api_key", "apikey", "secret", "passwd", "token", "ssid", "psk",
	};

	for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
		size_t kl = strlen(keys[i]);

		if (strncasecmp(p, keys[i], kl) != 0)
			continue;
		const char *q = p + kl;

		if (*q == '"' || *q == '\'')
			q++;
		while (*q == ' ' || *q == '\t')
			q++;
		if (*q != '=' && *q != ':')
			continue;
		q++;
		while (*q == ' ' || *q == '\t')
			q++;
		int qc = (*q == '"' || *q == '\'') ? *q++ : 0;

		*ksep = (size_t)(q - p);
		*qval = (qc != 0);
		if (qc) {
			while (*q && *q != qc && *q != '\n' && *q != '\r')
				q += (*q == '\\' && q[1]) ? 2 : 1;
			if (*q == qc)
				q++;
		} else {
			while (*q && !isspace((unsigned char)*q) && !strchr(",;&}]", *q))
				q++;
		}
		*tot = (size_t)(q - p);
		return 1;
	}
	return 0;
}

DIAG_SMALL
size_t diag_redact_text(const char *in, char *out, size_t cap)
{
	static const char *const khdrs[4] = { "ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-", "-----BEGIN " };

	if (!out || cap == 0)
		return 0;
	out[0] = '\0';
	if (!in)
		return 0;

	struct sb s = { .buf = out, .cap = cap };
	const char *p = in;

	while (*p && !s.ovf) {
		int pa = (p > in) && isalnum((unsigned char)p[-1]);
		int ph = (p > in) && (isxdigit((unsigned char)p[-1]) || p[-1] == ':' || p[-1] == '-');
		int pi = (p > in) && (isdigit((unsigned char)p[-1]) || p[-1] == '.');
		size_t cons = 0, ksep = 0;
		const char *sp = NULL;
		int qv = 0, khit = 0;

		if (!pa) {
			for (int i = 0; i < 4; i++) {
				if (!strncmp(p, khdrs[i], strlen(khdrs[i]))) {
					while (*p && *p != '\n' && *p != '\r')
						p++;
					sb_puts(&s, "<REDACTED_KEY>");
					khit = 1;
					break;
				}
			}
			if (khit)
				continue;
		}
		if (!pa && match_secret_kv(p, &ksep, &cons, &qv)) {
			for (size_t i = 0; i < ksep && !s.ovf; i++)
				sb_putc(&s, p[i]);
			sb_puts(&s, "<REDACTED>");
			if (qv && cons > ksep && (p[cons - 1] == '"' || p[cons - 1] == '\''))
				sb_putc(&s, p[cons - 1]);
			p += cons;
		} else if (!pa && match_serial(p, &sp, &cons)) {
			sb_puts(&s, sp);
			sb_puts(&s, "<REDACTED>");
			p += cons;
		} else if (!ph && match_mac(p, &cons)) {
			sb_puts(&s, "XX:XX:XX:XX:XX:XX");
			p += cons;
		} else if (!pi && match_ipv4(p, &cons)) {
			sb_puts(&s, "<REDACTED_IP>");
			p += cons;
		} else {
			unsigned char ch = (unsigned char)*p++;

			if (ch >= 0x20 || ch == '\n' || ch == '\t')
				sb_putc(&s, (char)ch);
		}
	}
	return s.len;
}

/* ---- Read-only path & file helpers ----------------------------------------------------------- */

DIAG_SMALL
static const char *mkpath(char *dst, size_t cap, const char *root, const char *rel)
{
	if (!root || !*root)
		return rel;
	snprintf(dst, cap, "%s%s", root, rel);
	return dst;
}

DIAG_SMALL
static size_t rd_buf(const char *path, char *buf, size_t cap)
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

DIAG_SMALL
static void trim(char *s)
{
	size_t n = strlen(s), l = 0;

	while (n > 0 && isspace((unsigned char)s[n - 1]))
		s[--n] = '\0';
	while (s[l] && isspace((unsigned char)s[l]))
		l++;
	if (l > 0)
		memmove(s, s + l, n - l + 1);
}

DIAG_SMALL
static int rd_num_at(const char *dir, const char *sub, const char *file, int is_u64, void *out)
{
	char path[512], buf[64];
	int n = sub ? snprintf(path, sizeof(path), "%s/%s/%s", dir, sub, file)
		    : snprintf(path, sizeof(path), "%s/%s", dir, file);

	if (n < 0 || n >= (int)sizeof(path) || rd_buf(path, buf, sizeof(buf)) == 0)
		return 0;
	trim(buf);
	char *end = NULL;

	errno = 0;
	if (is_u64) {
		if (!isdigit((unsigned char)buf[0]))
			return 0;
		unsigned long long v = strtoull(buf, &end, 10);

		if (end == buf || *end != '\0' || errno == ERANGE)
			return 0;
		*(uint64_t *)out = (uint64_t)v;
	} else {
		long v = strtol(buf, &end, 10);

		if (end == buf || *end != '\0' || errno == ERANGE)
			return 0;
		*(long *)out = v;
	}
	return 1;
}

DIAG_SMALL
static int rd_str(const char *path, char *out, size_t cap)
{
	char raw[256];

	if (rd_buf(path, raw, sizeof(raw)) == 0) {
		if (cap > 0)
			out[0] = '\0';
		return 0;
	}
	trim(raw);
	diag_redact_text(raw, out, cap);
	return out[0] != '\0';
}

DIAG_SMALL
static int rd_str_at(const char *dir, const char *sub, const char *file, char *out, size_t cap)
{
	char path[512];
	int n = sub ? snprintf(path, sizeof(path), "%s/%s/%s", dir, sub, file)
		    : snprintf(path, sizeof(path), "%s/%s", dir, file);

	return (n > 0 && n < (int)sizeof(path)) ? rd_str(path, out, cap) : 0;
}

DIAG_SMALL
static const char *jfind(const char *json, const char *key)
{
	char pat[48];

	if (snprintf(pat, sizeof(pat), "\"%s\"", key) >= (int)sizeof(pat))
		return NULL;
	const char *p = strstr(json, pat);

	if (!p)
		return NULL;
	p += strlen(pat);
	while (*p == ' ' || *p == '\t' || *p == ':')
		p++;
	return p;
}

DIAG_SMALL
static int jstr(const char *json, const char *key, char *out, size_t cap)
{
	const char *p = jfind(json, key);

	if (!p || *p++ != '"')
		return 0;
	size_t o = 0;

	while (*p && *p != '"' && o + 1 < cap) {
		if (*p == '\\' && p[1])
			p++;
		out[o++] = *p++;
	}
	out[o] = '\0';
	return 1;
}

DIAG_SMALL
static int jobj_ok(const char *s)
{
	if (!s || s[0] != '{')
		return 0;
	int d = 0, ins = 0, esc = 0;

	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (*p < 0x20 && *p != '\t' && *p != '\n' && *p != '\r')
			return 0;
		if (ins) {
			esc = esc ? 0 : (*p == '\\');
			if (!esc && *p == '"')
				ins = 0;
		} else if (*p == '"') {
			ins = 1;
		} else if (*p == '{' || *p == '[') {
			d++;
		} else if (*p == '}' || *p == ']') {
			if (--d < 0 || (d == 0 && p[1] != '\0'))
				return 0;
		}
	}
	return !ins && d == 0;
}

/* ---- Single-pass JSON sections --------------------------------------------------------------- */

DIAG_SMALL
static void emit_sys_mem(struct sb *o, const struct diag_paths *p, const struct diag_sys_in *si)
{
	char pb[512], raw[512], board[32] = "", model[96] = "", kern[128] = "";
	const char *proc = mkpath(pb, sizeof(pb), p->root, "/proc");
	size_t n = rd_buf(p->board_file ? p->board_file : "/proc/device-tree/chosen/w1700k,board", raw, sizeof(raw));

	if (n > 0) {
		char bt[32];

		if (health_parse_board(raw, n, bt, sizeof(bt)))
			diag_redact_text(bt, board, sizeof(board));
	}
	char mp[512];

	(void)rd_str(mkpath(mp, sizeof(mp), p->root, "/proc/device-tree/model"), model, sizeof(model));
	if (!p->root || !rd_str_at(proc, NULL, "version", kern, sizeof(kern))) {
		struct utsname u;

		if (uname(&u) == 0) {
			snprintf(raw, sizeof(raw), "%s %s %s", u.sysname, u.release, u.machine);
			diag_redact_text(raw, kern, sizeof(kern));
		}
	}
	uint64_t up = 0;
	int hup = rd_buf(p->uptime_file ? p->uptime_file : "/proc/uptime", raw, sizeof(raw)) > 0 &&
		  health_parse_uptime(raw, &up);
	double l1 = 0, l5 = 0, l15 = 0;
	int hld = rd_str_at(proc, NULL, "loadavg", raw, sizeof(raw)) &&
		  sscanf(raw, "%lf %lf %lf", &l1, &l5, &l15) == 3;

	unsigned long long mt = 0, mf = 0, ma = 0;
	int hm = 0, hma = 0;
	char mbuf[1024];

	if (rd_buf(p->meminfo_file ? p->meminfo_file : "/proc/meminfo", mbuf, sizeof(mbuf)) > 0) {
		for (const char *c = mbuf; *c; ) {
			const char *nl = strchr(c, '\n');
			unsigned long long v = 0;

			if (!strncmp(c, "MemTotal:", 9) && sscanf(c + 9, "%llu", &v) == 1) {
				mt = v / 1024;
				hm = 1;
			} else if (!strncmp(c, "MemFree:", 8) && sscanf(c + 8, "%llu", &v) == 1) {
				mf = v / 1024;
				hm = 1;
			} else if (!strncmp(c, "MemAvailable:", 13) && sscanf(c + 13, "%llu", &v) == 1) {
				ma = v / 1024;
				hm = hma = 1;
			}
			if (!nl)
				break;
			c = nl + 1;
		}
		if (!hma)
			ma = mf;
	}
	struct statvfs st;
	uint64_t wt = 0, wf = 0, wu = 0;
	int hw = p->work_dir && *p->work_dir && statvfs(p->work_dir, &st) == 0 && st.f_blocks > 0;

	if (hw) {
		uint64_t fsz = st.f_frsize ? (uint64_t)st.f_frsize : (uint64_t)st.f_bsize;
		uint64_t tb = (uint64_t)st.f_blocks * fsz, fb = (uint64_t)st.f_bavail * fsz;

		wt = tb >> 20;
		wf = fb >> 20;
		wu = (tb > fb) ? ((tb - fb) >> 20) : 0;
	}

	sb_puts(o, "{\"schema\":1,\"redacted\":true,\"system\":{");
	sb_jkv_str(o, "\"board\":", board, 1);
	sb_jkv_str(o, ",\"model\":", model, 1);
	sb_jkv_str(o, ",\"kernel\":", kern, 0);
	sb_jkv_l(o, ",\"uptime_s\":", (long)up, hup);
	if (si && si->cpu_valid)
		sb_printf(o, ",\"cpu_pct\":%.1f", si->cpu_pct);
	else
		sb_puts(o, ",\"cpu_pct\":null");
	if (hld)
		sb_printf(o, ",\"loadavg\":[%.2f,%.2f,%.2f]", l1, l5, l15);
	else
		sb_puts(o, ",\"loadavg\":null");
	sb_printf(o, ",\"ota_pending\":%s,\"ota_known\":%s},\"memory\":{",
		  (si && si->ota_pending) ? "true" : "false", (si && si->ota_known) ? "true" : "false");
	if (hm)
		sb_printf(o, "\"total_mb\":%llu,\"free_mb\":%llu,\"avail_mb\":%llu", mt, mf, ma);
	else
		sb_puts(o, "\"total_mb\":null,\"free_mb\":null,\"avail_mb\":null");
	if (hw)
		sb_printf(o, ",\"work_total_mb\":%llu,\"work_free_mb\":%llu,\"work_used_mb\":%llu}",
			  (unsigned long long)wt, (unsigned long long)wf, (unsigned long long)wu);
	else
		sb_puts(o, ",\"work_total_mb\":null,\"work_free_mb\":null,\"work_used_mb\":null}");
}

DIAG_SMALL
static void emit_hwmon(struct sb *o, const char *hdir)
{
	int cnt = 0;

	sb_puts(o, ",\"hwmon\":[");
	DIR *dir = (hdir && *hdir) ? opendir(hdir) : NULL;

	if (dir) {
		struct dirent *de;

		while ((de = readdir(dir)) != NULL && cnt < 16) {
			char chip[24], f[24];

			if (strncmp(de->d_name, "hwmon", 5) != 0 ||
			    !rd_str_at(hdir, de->d_name, "name", chip, sizeof(chip)))
				continue;
			for (int i = 1; i <= 5 && cnt < 16; i++) {
				long flt = 0, mv = 0;

				snprintf(f, sizeof(f), "temp%d_fault", i);
				if (rd_num_at(hdir, de->d_name, f, 0, &flt) && flt != 0)
					continue;
				snprintf(f, sizeof(f), "temp%d_input", i);
				if (!rd_num_at(hdir, de->d_name, f, 0, &mv) || mv < -40000l || mv >= 125000l)
					continue;
				sb_jkv_str(o, cnt++ ? ",{\"chip\":" : "{\"chip\":", chip, 0);
				sb_jkv_str(o, ",\"sensor\":", f, 0);
				sb_printf(o, ",\"value\":%.1f,\"unit\":\"C\"}", (double)mv / 1000.0);
			}
			for (int i = 1; i <= 2 && cnt < 16; i++) {
				for (int k = 0; k < 2 && cnt < 16; k++) {
					long v = 0;

					snprintf(f, sizeof(f), k ? "pwm%d" : "fan%d_input", i);
					if (!rd_num_at(hdir, de->d_name, f, 0, &v) || v < 0 || v > (k ? 255l : 100000l))
						continue;
					sb_jkv_str(o, cnt++ ? ",{\"chip\":" : "{\"chip\":", chip, 0);
					sb_jkv_str(o, ",\"sensor\":", f, 0);
					sb_printf(o, ",\"value\":%ld,\"unit\":\"%s\"}", v, k ? "pwm" : "RPM");
				}
			}
		}
		closedir(dir);
	}
	sb_putc(o, ']');
}

DIAG_SMALL
static void emit_storage(struct sb *o, const char *root)
{
	char up[512], mp[512];
	const char *udir = mkpath(up, sizeof(up), root, "/sys/class/ubi");
	const char *mdir = mkpath(mp, sizeof(mp), root, "/sys/class/mtd");

	sb_puts(o, ",\"storage\":{\"ubi_devices\":[");
	for (int pass = 0; pass < 2; pass++) {
		if (pass == 1)
			sb_puts(o, "],\"ubi_volumes\":[");
		DIR *dir = opendir(udir);
		int cnt = 0;

		if (!dir)
			continue;
		struct dirent *de;

		while ((de = readdir(dir)) != NULL && cnt < 16) {
			if (strncmp(de->d_name, "ubi", 3) != 0 || !isdigit((unsigned char)de->d_name[3]))
				continue;
			int is_vol = strchr(de->d_name, '_') != NULL;

			if (is_vol != pass)
				continue;
			char dc[20];

			diag_redact_text(de->d_name, dc, sizeof(dc));
			if (!is_vol) {
				long eb = 0, mtdn = -1, tot = 0, av = 0, bad = 0, ec = 0, rb = 0;

				if (!rd_num_at(udir, de->d_name, "eraseblock_size", 0, &eb))
					continue;
				(void)rd_num_at(udir, de->d_name, "mtd_num", 0, &mtdn);
				(void)rd_num_at(udir, de->d_name, "total_eraseblocks", 0, &tot);
				(void)rd_num_at(udir, de->d_name, "avail_eraseblocks", 0, &av);
				(void)rd_num_at(udir, de->d_name, "bad_peb_count", 0, &bad);
				(void)rd_num_at(udir, de->d_name, "max_ec", 0, &ec);
				(void)rd_num_at(udir, de->d_name, "reserved_for_bad", 0, &rb);
				sb_jkv_str(o, cnt++ ? ",{\"dev\":" : "{\"dev\":", dc, 0);
				sb_printf(o, ",\"mtd_num\":%ld,\"eb_size\":%ld,\"total_ebs\":%ld,"
					  "\"avail_ebs\":%ld,\"bad_pebs\":%ld,\"max_ec\":%ld,\"reserved_for_bad\":%ld}",
					  mtdn, eb, tot, av, bad, ec, rb);
			} else {
				char vn[32];
				long rebs = 0, ueb = 0;
				uint64_t db = 0;

				if (!rd_str_at(udir, de->d_name, "name", vn, sizeof(vn)))
					continue;
				(void)rd_num_at(udir, de->d_name, "reserved_ebs", 0, &rebs);
				(void)rd_num_at(udir, de->d_name, "usable_eb_size", 0, &ueb);
				(void)rd_num_at(udir, de->d_name, "data_bytes", 1, &db);
				uint64_t capb = (rebs > 0 && ueb > 0) ? (uint64_t)rebs * (uint64_t)ueb : 0;

				sb_jkv_str(o, cnt++ ? ",{\"dev\":" : "{\"dev\":", dc, 0);
				sb_jkv_str(o, ",\"name\":", vn, 0);
				sb_printf(o, ",\"reserved_ebs\":%ld,\"usable_eb_size\":%ld,"
					  "\"data_bytes\":%llu,\"capacity_bytes\":%llu}",
					  rebs, ueb, (unsigned long long)db, (unsigned long long)capb);
			}
		}
		closedir(dir);
	}

	sb_puts(o, "],\"mtd\":[");
	DIR *dir = opendir(mdir);

	if (dir) {
		struct dirent *de;
		int cnt = 0;

		while ((de = readdir(dir)) != NULL && cnt < 16) {
			if (strncmp(de->d_name, "mtd", 3) != 0 || !isdigit((unsigned char)de->d_name[3]))
				continue;
			const char *q = de->d_name + 3;

			while (isdigit((unsigned char)*q))
				q++;
			char mn[32], dc[16];

			if (*q != '\0' || !rd_str_at(mdir, de->d_name, "name", mn, sizeof(mn)))
				continue;
			diag_redact_text(de->d_name, dc, sizeof(dc));
			uint64_t sz = 0, esz = 0, wsz = 0, oob = 0;
			long bb = -1, ef = -1, cb = -1;

			(void)rd_num_at(mdir, de->d_name, "size", 1, &sz);
			(void)rd_num_at(mdir, de->d_name, "erasesize", 1, &esz);
			(void)rd_num_at(mdir, de->d_name, "writesize", 1, &wsz);
			(void)rd_num_at(mdir, de->d_name, "oobsize", 1, &oob);
			(void)rd_num_at(mdir, de->d_name, "bad_blocks", 0, &bb);
			(void)rd_num_at(mdir, de->d_name, "ecc_failures", 0, &ef);
			(void)rd_num_at(mdir, de->d_name, "corrected_bits", 0, &cb);
			sb_jkv_str(o, cnt++ ? ",{\"dev\":" : "{\"dev\":", dc, 0);
			sb_jkv_str(o, ",\"name\":", mn, 0);
			sb_printf(o, ",\"size\":%llu,\"erasesize\":%llu,\"writesize\":%llu,\"oobsize\":%llu",
				  (unsigned long long)sz, (unsigned long long)esz,
				  (unsigned long long)wsz, (unsigned long long)oob);
			sb_jkv_l(o, ",\"bad_blocks\":", bb, bb >= 0);
			sb_jkv_l(o, ",\"ecc_failures\":", ef, ef >= 0);
			sb_jkv_l(o, ",\"corrected_bits\":", cb, cb >= 0);
			sb_putc(o, '}');
		}
		closedir(dir);
	}
	sb_puts(o, "]}");
}

DIAG_SMALL
static void emit_net(struct sb *o, const char *ndir)
{
	static const char *const sf[8] = {
		"statistics/rx_packets", "statistics/tx_packets",
		"statistics/rx_bytes", "statistics/tx_bytes",
		"statistics/rx_dropped", "statistics/tx_dropped",
		"statistics/rx_errors", "statistics/tx_errors",
	};

	sb_puts(o, ",\"network\":[");
	DIR *dir = (ndir && *ndir) ? opendir(ndir) : NULL;

	if (dir) {
		struct dirent *de;
		int cnt = 0;

		while ((de = readdir(dir)) != NULL && cnt < 12) {
			long mtu = 0, spd = -1, car = -1;

			/* NEVER read <iface>/address (MAC). */
			if (de->d_name[0] == '.' || !strcmp(de->d_name, "lo") ||
			    !rd_num_at(ndir, de->d_name, "mtu", 0, &mtu) || mtu <= 0)
				continue;
			char name[24], state[16] = "unknown", dup[12] = "";
			uint64_t v[8] = { 0 };

			diag_redact_text(de->d_name, name, sizeof(name));
			(void)rd_str_at(ndir, de->d_name, "operstate", state, sizeof(state));
			(void)rd_str_at(ndir, de->d_name, "duplex", dup, sizeof(dup));
			if (rd_num_at(ndir, de->d_name, "carrier", 0, &car))
				car = car != 0;
			if (!rd_num_at(ndir, de->d_name, "speed", 0, &spd) || spd <= 0 || spd > 400000l)
				spd = (car == 0 || !strcmp(state, "down")) ? 0 : -1;
			for (int i = 0; i < 8; i++)
				(void)rd_num_at(ndir, de->d_name, sf[i], 1, &v[i]);
			sb_jkv_str(o, cnt++ ? ",{\"iface\":" : "{\"iface\":", name, 0);
			sb_jkv_str(o, ",\"state\":", state, 0);
			sb_jkv_str(o, ",\"duplex\":", dup, 1);
			sb_jkv_l(o, ",\"carrier\":", car, car >= 0);
			sb_jkv_l(o, ",\"speed_mbps\":", spd, spd >= 0);
			sb_printf(o, ",\"mtu\":%ld,\"rx_packets\":%llu,\"tx_packets\":%llu,"
				  "\"rx_bytes\":%llu,\"tx_bytes\":%llu,\"rx_dropped\":%llu,\"tx_dropped\":%llu,"
				  "\"rx_errors\":%llu,\"tx_errors\":%llu}",
				  mtu, (unsigned long long)v[0], (unsigned long long)v[1],
				  (unsigned long long)v[2], (unsigned long long)v[3],
				  (unsigned long long)v[4], (unsigned long long)v[5],
				  (unsigned long long)v[6], (unsigned long long)v[7]);
		}
		closedir(dir);
	}
	sb_putc(o, ']');
}

DIAG_SMALL
static void emit_driver(struct sb *o, const struct diag_paths *p)
{
	char pb[512], mod_st[24] = "", sdr_json[320] = "";
	const char *mdir = mkpath(pb, sizeof(pb), p->root, "/sys/module/w1700k_sdr");
	long refcnt = -1;

	(void)rd_str_at(mdir, NULL, "initstate", mod_st, sizeof(mod_st));
	(void)rd_num_at(mdir, NULL, "refcnt", 0, &refcnt);

	const char *sdev = mkpath(pb, sizeof(pb), p->root, "/dev/w1700k-sdr");
	struct stat st;
	int present = stat(sdev, &st) == 0;

	if (present) {
		int fd = open(sdev, O_RDONLY | O_NONBLOCK | O_CLOEXEC);

		if (fd >= 0) {
			char raw[320];
			ssize_t n = read(fd, raw, sizeof(raw) - 1);

			close(fd);
			if (n > 0) {
				raw[n] = '\0';
				trim(raw);
				if (jobj_ok(raw)) {
					diag_redact_text(raw, sdr_json, sizeof(sdr_json));
					if (!jobj_ok(sdr_json))
						sdr_json[0] = '\0';
				}
			}
		}
	}

	sb_printf(o, ",\"driver\":{\"device_present\":%s", present ? "true" : "false");
	sb_jkv_str(o, ",\"module_state\":", mod_st, 1);
	sb_jkv_l(o, ",\"module_refcnt\":", refcnt, refcnt >= 0);
	sb_printf(o, ",\"status\":%s,\"pci\":[", sdr_json[0] ? sdr_json : "null");

	const char *pdir = mkpath(pb, sizeof(pb), p->root, "/sys/bus/pci/devices");
	DIR *dir = opendir(pdir);

	if (dir) {
		struct dirent *de;
		int cnt = 0;

		while ((de = readdir(dir)) != NULL && cnt < 8) {
			char vend[12], dev[12], spd[20] = "", wid[8] = "", drv[32] = "unbound", slot[20];
			char lp[512], lnk[256];

			if (de->d_name[0] == '.' ||
			    !rd_str_at(pdir, de->d_name, "vendor", vend, sizeof(vend)) ||
			    !rd_str_at(pdir, de->d_name, "device", dev, sizeof(dev)))
				continue;
			diag_redact_text(de->d_name, slot, sizeof(slot));
			(void)rd_str_at(pdir, de->d_name, "current_link_speed", spd, sizeof(spd));
			(void)rd_str_at(pdir, de->d_name, "current_link_width", wid, sizeof(wid));
			if (snprintf(lp, sizeof(lp), "%s/%s/driver", pdir, de->d_name) < (int)sizeof(lp)) {
				ssize_t rl = readlink(lp, lnk, sizeof(lnk) - 1);

				if (rl > 0) {
					lnk[rl] = '\0';
					const char *b = strrchr(lnk, '/');

					diag_redact_text(b ? b + 1 : lnk, drv, sizeof(drv));
				}
			}
			sb_jkv_str(o, cnt++ ? ",{\"slot\":" : "{\"slot\":", slot, 0);
			sb_jkv_str(o, ",\"vendor\":", vend, 0);
			sb_jkv_str(o, ",\"device\":", dev, 0);
			sb_jkv_str(o, ",\"speed\":", spd, 0);
			sb_jkv_str(o, ",\"width\":", wid, 0);
			sb_jkv_str(o, ",\"driver\":", drv, 0);
			sb_putc(o, '}');
		}
		closedir(dir);
	}

	char sbuf[1024], rsess[32] = "", rbusy[64] = "", rsha[20] = "", fsch[16] = "", fsum[256] = "";
	int rloaded = -1, rtx = 0;

	if (rd_buf(p->state_file ? p->state_file : "/tmp/w1700k-state.json", sbuf, sizeof(sbuf)) > 0) {
		const char *vp;
		char tmp[80];

		if ((vp = jfind(sbuf, "loaded")) != NULL)
			rloaded = !strncmp(vp, "true", 4) ? 1 : (!strncmp(vp, "false", 5) ? 0 : -1);
		if ((vp = jfind(sbuf, "tx")) != NULL)
			rtx = !strncmp(vp, "true", 4);
		if (jstr(sbuf, "session", tmp, sizeof(tmp)))
			diag_redact_text(tmp, rsess, sizeof(rsess));
		if (jstr(sbuf, "busy", tmp, sizeof(tmp)))
			diag_redact_text(tmp, rbusy, sizeof(rbusy));
		if (jstr(sbuf, "firmware_sha256", tmp, sizeof(tmp)))
			snprintf(rsha, sizeof(rsha), "%.16s", tmp);
	}

	char fbuf[2048];
	const char *fjp = mkpath(pb, sizeof(pb), p->root, "/usr/share/w1700k/firmware/firmware.json");

	if (rd_buf(fjp, fbuf, sizeof(fbuf)) > 0) {
		const char *sp = jfind(fbuf, "schema");

		if (sp) {
			size_t i = 0;

			while (isdigit((unsigned char)sp[i]) && i + 1 < sizeof(fsch)) {
				fsch[i] = sp[i];
				i++;
			}
		}
		struct sb fs = { .buf = fsum, .cap = sizeof(fsum) };
		const char *cur = fbuf;
		int cnt = 0;

		while ((cur = strstr(cur, "\"role\"")) != NULL && cnt < 8) {
			char role[24] = "", sha[24] = "", rc[24];

			if (jstr(cur, "role", role, sizeof(role))) {
				(void)jstr(cur, "sha256", sha, sizeof(sha));
				diag_redact_text(role, rc, sizeof(rc));
				sb_printf(&fs, "%s%s:%.12s", cnt++ ? ", " : "", rc, sha[0] ? sha : "?");
			}
			cur += 6;
		}
	}

	sb_printf(o, "],\"radio_state\":{\"loaded\":%s,\"tx\":%s",
		  rloaded > 0 ? "true" : (rloaded == 0 ? "false" : "null"), rtx ? "true" : "false");
	sb_jkv_str(o, ",\"session\":", rsess, 1);
	sb_jkv_str(o, ",\"busy\":", rbusy, 1);
	sb_jkv_str(o, ",\"firmware_sha256_prefix\":", rsha, 1);
	sb_jkv_str(o, "},\"firmware\":{\"schema\":", fsch, 1);
	sb_jkv_str(o, ",\"summary\":", fsum, 1);
	sb_puts(o, "}}");
}

DIAG_SMALL
static long proc_rss(const char *pdir, long pid)
{
	char path[512], buf[2048];

	if (snprintf(path, sizeof(path), "%s/%ld/status", pdir, pid) >= (int)sizeof(path) ||
	    rd_buf(path, buf, sizeof(buf)) == 0)
		return -1;
	const char *p = strstr(buf, "VmRSS:");
	unsigned long kb = 0;

	return (p && sscanf(p + 6, "%lu", &kb) == 1) ? (long)kb : -1;
}

DIAG_SMALL
static void emit_services(struct sb *o, const char *root, const struct diag_sys_in *si,
			  const struct diag_svc_in *svcs, int n_svcs)
{
	char pb[512];
	const char *pdir = mkpath(pb, sizeof(pb), root, "/proc");
	int cap = n_svcs < 15 ? n_svcs : 15;
	long pids[16] = { 0 }, rss[16];
	int runs[16] = { 0 };

	for (int i = 0; i < 16; i++)
		rss[i] = -1;
	for (int i = 0; i < cap; i++)
		runs[i] = svcs[i].running;

	DIR *dir = opendir(pdir);

	if (dir) {
		struct dirent *de;

		while ((de = readdir(dir)) != NULL) {
			char *end = NULL;
			long pid = isdigit((unsigned char)de->d_name[0]) ? strtol(de->d_name, &end, 10) : 0;

			if (!end || *end != '\0' || pid <= 0)
				continue;
			char comm[64] = "", cmd[256] = "", statb[256] = "", lp[512];
			const char *cb = NULL;

			if (snprintf(lp, sizeof(lp), "%s/%ld/comm", pdir, pid) < (int)sizeof(lp)) {
				(void)rd_buf(lp, comm, sizeof(comm));
				trim(comm);
			}
			if (snprintf(lp, sizeof(lp), "%s/%ld/cmdline", pdir, pid) < (int)sizeof(lp) &&
			    rd_buf(lp, cmd, sizeof(cmd)) > 0) {
				const char *sl = strrchr(cmd, '/');

				cb = sl ? sl + 1 : cmd;
			}
			for (int i = 0; i < cap; i++) {
				if (pids[i] > 0 || !svcs[i].daemon || !svcs[i].daemon[0])
					continue;
				if ((comm[0] && !strcmp(comm, svcs[i].daemon)) ||
				    (cb && !strcmp(cb, svcs[i].daemon))) {
					if (snprintf(lp, sizeof(lp), "%s/%ld/stat", pdir, pid) < (int)sizeof(lp) &&
					    rd_buf(lp, statb, sizeof(statb)) > 0) {
						const char *rp = strrchr(statb, ')');

						if (rp && rp[1] == ' ' && rp[2] && !strchr("ZXx", rp[2])) {
							pids[i] = pid;
							runs[i] = 1;
							rss[i] = proc_rss(pdir, pid);
						}
					}
				}
			}
		}
		closedir(dir);
	}

	sb_puts(o, ",\"services\":[");
	long hpid = (si && si->self_pid > 0) ? si->self_pid : (long)getpid();
	long hrss = proc_rss(pdir, hpid);

	for (int i = 0; i <= cap; i++) {
		char id[24], dm[32], st[20];
		int run, held;
		long pid, rkb;

		if (i < cap) {
			diag_redact_text(svcs[i].id, id, sizeof(id));
			diag_redact_text(svcs[i].daemon, dm, sizeof(dm));
			diag_redact_text(svcs[i].state, st, sizeof(st));
			run = runs[i];
			held = svcs[i].held;
			pid = pids[i];
			rkb = rss[i];
		} else {
			snprintf(id, sizeof(id), "hub");
			snprintf(dm, sizeof(dm), "w1700k-hubd");
			snprintf(st, sizeof(st), "listening");
			run = 1;
			held = 0;
			pid = hpid;
			rkb = hrss;
		}
		sb_jkv_str(o, i ? ",{\"id\":" : "{\"id\":", id, 0);
		sb_jkv_str(o, ",\"daemon\":", dm, 0);
		sb_jkv_str(o, ",\"state\":", st, 0);
		sb_printf(o, ",\"running\":%s,\"held\":%s", run ? "true" : "false", held ? "true" : "false");
		sb_jkv_l(o, ",\"pid\":", pid, pid > 0);
		sb_jkv_l(o, ",\"rss_kb\":", rkb, rkb >= 0);
		sb_putc(o, '}');
	}
	sb_puts(o, "]}\n");
}

/* Convert our own sanitized JSON into a readable plain-text report without duplicating emitters. */
DIAG_SMALL
static void json_to_txt(const char *js, struct sb *o)
{
	sb_puts(o, "# W1700K Sanitized Diagnostics Report (read-only, redacted)\n");
	int depth = 0, ins = 0, esc = 0;

	for (const char *p = js; *p && !o->ovf; p++) {
		char c = *p;

		if (ins) {
			if (esc) {
				sb_putc(o, c);
				esc = 0;
			} else if (c == '\\') {
				esc = 1;
			} else if (c == '"') {
				ins = 0;
			} else {
				sb_putc(o, c);
			}
			continue;
		}
		if (c == '"') {
			ins = 1;
		} else if (c == '{' || c == '[') {
			depth++;
			if (p[1] != '}' && p[1] != ']') {
				sb_putc(o, '\n');
				for (int i = 1; i < depth; i++)
					sb_puts(o, "  ");
			}
		} else if (c == '}' || c == ']') {
			if (depth > 0)
				depth--;
		} else if (c == ',') {
			sb_putc(o, '\n');
			for (int i = 1; i < depth; i++)
				sb_puts(o, "  ");
		} else if (c == ':') {
			sb_puts(o, ": ");
		} else if (c > ' ') {
			sb_putc(o, c);
		}
	}
	sb_putc(o, '\n');
}

DIAG_SMALL
int diag_build(const struct diag_paths *paths, const struct diag_sys_in *sys_in,
	       const struct diag_svc_in *svcs_in, int n_svcs_in,
	       int want_txt, char *buf, size_t cap)
{
	if (!buf || cap < 128)
		return -1;
	struct diag_paths def = {
		.hwmon_dir = "/sys/class/hwmon",
		.work_dir = "/work",
		.net_dir = "/sys/class/net",
		.state_file = "/tmp/w1700k-state.json",
		.board_file = "/proc/device-tree/chosen/w1700k,board",
		.meminfo_file = "/proc/meminfo",
		.uptime_file = "/proc/uptime",
	};

	if (!paths)
		paths = &def;
	size_t half = cap / 2;
	struct sb o = want_txt ? (struct sb){ .buf = buf + half, .cap = cap - half }
			       : (struct sb){ .buf = buf, .cap = cap };

	emit_sys_mem(&o, paths, sys_in);
	emit_hwmon(&o, paths->hwmon_dir);
	emit_storage(&o, paths->root);
	emit_net(&o, paths->net_dir);
	emit_driver(&o, paths);
	emit_services(&o, paths->root, sys_in, svcs_in, n_svcs_in);
	if (o.ovf)
		return -1;
	if (!want_txt)
		return (int)o.len;

	struct sb t = { .buf = buf, .cap = half };

	json_to_txt(buf + half, &t);
	return t.ovf ? -1 : (int)t.len;
}
