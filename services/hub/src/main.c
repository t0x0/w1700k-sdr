// SPDX-License-Identifier: MIT
/*
 * w1700k-hubd [--listen ADDRESS] [--port N] [--state FILE] [--status FILE] [--port-file FILE]
 *             [--sniffer-script PATH] [--sniffer-run DIR] [--sniffer-port N]
 *             [--elrs-script PATH]    [--elrs-run DIR]    [--elrs-port N]
 *             [--esb-script PATH]     [--esb-run DIR]     [--esb-pcap-port N] [--esb-http-port N]
 *             [--droneid-script PATH] [--droneid-run DIR] [--droneid-port N]
 *             [--sdr-script PATH]     [--sdr-run DIR]     [--sdr-port N]
 *
 * Lightweight single-thread poll() HTTP/1.1 control hub for the W1700K SDR unit.
 * Never opens /dev/w1700k-sdr: stays running permanently so the operator can launch/stop
 * any of the four on-unit sniffers (802.11 Wi-Fi, ExpressLRS, nRF24/ESB, DJI DroneID)
 * or the Wideband SDR UDP IQ stream (w1700k-sdr / mt7996-stream), inspect live status,
 * and jump straight into each daemon's Web SPA.
 *
 * Control scripts execute asynchronously inside the poll() loop (with process-group
 * isolation and bounded timeouts) so GET / and GET /api/services stay responsive and
 * SIGTERM shuts down cleanly at all times.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "diag.h"
#include "health.h"
#include "logs.h"
#include "thermal.h"
#include "triband_occ.h"

extern const unsigned char hub_web_index_html[];
extern const size_t hub_web_index_html_len;

#define HTTP_CLIENTS_MAX 32
#define TICK_MS 50
#define REBIND_MS 1000
#define REQ_TIMEOUT_MS 5000
#define RESP_TIMEOUT_MS 15000
#define REQ_BUF_MAX 4096
#define PROXY_BUF_SIZE 16384
#define PROXY_CONNECT_TIMEOUT_MS 3000
#define PROXY_IDLE_TIMEOUT_MS 120000
#define SVC_JSON_MAX 131072
#define RESP_BUF_MAX 524288
#define SCRIPT_TIMEOUT_MS 35000
#define CPU_SAMPLE_MS 5000
#define CPU_INIT_MS 1000
#define HEALTH_SAMPLE_MS 5000
#define OTA_PROBE_TIMEOUT_MS 15000
#define OTA_POLL_IDLE_MS 300000
#define OTA_POLL_PENDING_MS 30000
#define OTA_POLL_RETRY_MS 10000
#define MAX_CPUS 16
#define NUM_SERVICES 11

enum svc_idx {
	SVC_SNIFFER = 0,
	SVC_SIGWATCH = 1,
	SVC_GPSVIEW = 2,
	SVC_SPECTRUM = 3,
	SVC_RADAR = 4,
	SVC_ELRS = 5,
	SVC_ESB = 6,
	SVC_ESB_VIDEO = 7,
	SVC_DRONEID = 8,
	SVC_SDR = 9,
	SVC_TX = 10
};

struct service_cfg {
	const char *id;
	const char *name;
	const char *daemon;
	const char *description;
	const char *script;
	const char *run_dir;
	int spa_port;		/* 0 if daemon has no on-unit web SPA */
	int pcap_port;		/* PCAP-over-IP port (or UDP IQ port for SDR) */
};

struct hub_cfg {
	const char *listen;
	int port;
	const char *state_file;
	const char *status_file;
	const char *port_file;
	const char *gps_script;
	const char *efr32_script;
	const char *ota_script;
	const char *ota_confirmed_file;
	const char *durable_lock;
	const char *conf_dir;
	const char *overrides_script;
	uint64_t ota_poll_idle_ms;
	uint64_t ota_poll_pending_ms;
	const char *diag_root;
	const char *logs_dir;
	const char *thermal_etc_conf;
	const char *thermal_run_conf;
	const char *reset_bin;
	const char *radio_dev;
	const char *led_etc_conf;
	const char *led_run_mode;
	const char *led_hints_dir;
	const char *led_identify_file;
	const char *serial_file;
	const char *proc_mtd;
	const char *mtd_dir;
	uint64_t health_interval_ms;
	struct health_paths health;
	struct service_cfg svcs[NUM_SERVICES];
};

enum client_mode {
	CLI_REQ = 0,
	CLI_WAIT_ACTION,
	CLI_RESP,
	CLI_PROXY_CONNECT,
	CLI_PROXY_STREAM
};

struct http_client {
	int fd;
	enum client_mode mode;
	char req[REQ_BUF_MAX];
	size_t req_len;
	uint64_t mode_start_ms;
	uint8_t *resp_heap;
	const uint8_t *resp_ptr;
	size_t resp_len, resp_sent;
	/* Non-blocking reverse proxy (/svc/<id>/...) state; buffers allocated only while proxying. */
	int up_fd;
	int up_svc_idx;
	uint16_t up_port;
	uint8_t up_fallback_tried;
	uint8_t up_eof;
	uint8_t up_sent_any;
	uint8_t *up_req;
	size_t up_req_len, up_req_sent;
	uint8_t *up_buf;
	size_t up_buf_off, up_buf_len;
	uint64_t up_last_io_ms;
};

/* Non-blocking child-script job driven by the main poll() loop. */
struct action_job {
	int active;
	int client_idx;
	int is_all;
	int is_gps;
	int is_efr32;		/* 1 when running w1700k-efr32 on|off [--keep] */
	int is_ota;		/* 1 when running system-update confirm */
	int is_override;	/* 1 when running w1700k-overrides save|clear <svc> [path] */
	int is_handoff;		/* 1 when spawned by POST /api/handoff */
	int handoff_have_freq;
	double handoff_freq_mhz;
	char handoff_band[8];
	int handoff_overrides_written;
	char handoff_redirect[64];
	int handoff_spa_port;
	int svc_idx;		/* single service index, or current index in all-stop */
	const char *cmd;	/* "start", "stop", "on", "off", "confirm", "save", or "clear" */
	const char *arg2;	/* optional second arg (e.g. "--keep" or service id) */
	const char *arg3;	/* optional third arg (e.g. override.conf path) */
	char ov_svc[32];
	char ov_path[512];
	pid_t pid;
	int pipe_fd;
	uint64_t step_deadline_ms;
	int any_fail;
	char step_out[1024];
	size_t step_used;
	char agg_out[1024];
	size_t agg_used;
};

/* Non-blocking background `system-update status` probe driven by poll(). */
struct ota_probe {
	int active;
	pid_t pid;
	int pipe_fd;
	uint64_t deadline_ms;
	uint64_t next_probe_ms;
	char out[1024];
	size_t used;
};

struct gps_hw_state {
	int available;
	int valid;
	uint64_t last_sample_ms;
	char gps[16];
	char start[16];
	char port[16];
};

struct cpu_ticks {
	uint64_t total;
	uint64_t idle;
};

struct cpu_meter {
	int have_prev;
	int ready;
	int ncpus;
	uint64_t last_sample_ms;
	struct cpu_ticks prev_all;
	struct cpu_ticks prev_core[MAX_CPUS];
	double total_pct;
	double core_pct[MAX_CPUS];
	double load1;
	int have_load;
};

struct hub_server {
	struct hub_cfg cfg;
	struct sockaddr_in addr;
	int listener;
	int bound_port;
	struct http_client clients[HTTP_CLIENTS_MAX];
	struct action_job job;
	struct cpu_meter cpu;
	struct sys_health health;
	struct thermal_state thermal;
	int led_mode;
	int led_fault_hint_written;
	int have_serial;
	char unit_serial[64];
	struct ota_probe ota_probe;
	struct gps_hw_state gps_hw;
	struct gps_hw_state efr32_hw;
	struct triband_occ_tracker triband_tracker;
	struct triband_occ_snapshot triband_occ;
	uint64_t triband_last_ms;
	uint64_t requests;
	char *radio_buf;
	char *svc_buf;
	char *resp_buf;
};

struct sb {
	char *buf;
	size_t cap;
	size_t len;
	int truncated;
};

static volatile sig_atomic_t stopping;

static void on_signal(int sig)
{
	(void)sig;
	stopping = 1;
}

static uint64_t now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000ull + (uint64_t)t.tv_nsec / 1000000ull;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-hubd: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

/* ---- overflow-safe string builder ------------------------------------------------------------ */

static void sb_init(struct sb *sb, char *buf, size_t cap)
{
	sb->buf = buf;
	sb->cap = cap;
	sb->len = 0;
	sb->truncated = 0;
	if (cap > 0)
		buf[0] = '\0';
}

static void sb_puts(struct sb *sb, const char *s)
{
	if (!s || sb->cap == 0)
		return;
	while (*s) {
		if (sb->len + 1 >= sb->cap) {
			sb->truncated = 1;
			break;
		}
		sb->buf[sb->len++] = *s++;
	}
	sb->buf[sb->len] = '\0';
}

static void sb_printf(struct sb *sb, const char *fmt, ...)
{
	va_list ap;

	if (sb->cap == 0 || sb->len + 1 >= sb->cap) {
		sb->truncated = 1;
		return;
	}
	va_start(ap, fmt);
	int r = vsnprintf(sb->buf + sb->len, sb->cap - sb->len, fmt, ap);
	va_end(ap);
	if (r < 0) {
		sb->truncated = 1;
		return;
	}
	if ((size_t)r >= sb->cap - sb->len) {
		sb->len = sb->cap - 1;
		sb->buf[sb->len] = '\0';
		sb->truncated = 1;
	} else {
		sb->len += (size_t)r;
	}
}

static void sb_put_json_str(struct sb *sb, const char *s)
{
	sb_puts(sb, "\"");
	for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			sb_printf(sb, "\\%c", (char)*p);
		else if (*p == '\n')
			sb_puts(sb, "\\n");
		else if (*p == '\r')
			sb_puts(sb, "\\r");
		else if (*p == '\t')
			sb_puts(sb, "\\t");
		else if (*p < 0x20 || *p == 0x7f)
			sb_printf(sb, "\\u%04x", (unsigned)*p);
		else if (sb->len + 1 < sb->cap) {
			sb->buf[sb->len++] = (char)*p;
			sb->buf[sb->len] = '\0';
		} else {
			sb->truncated = 1;
		}
	}
	sb_puts(sb, "\"");
}

/* ---- top-level JSON extractor (string/depth aware) ------------------------------------------- */

static const char *json_find_val(const char *body, const char *key)
{
	if (!body || !key)
		return NULL;
	size_t klen = strlen(key);
	const char *p = body;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return NULL;
	int depth = 0;

	while (*p) {
		if (*p == '"') {
			const char *s = p + 1;
			const char *e = s;

			while (*e && *e != '"') {
				if (*e == '\\' && e[1])
					e += 2;
				else
					e++;
			}
			if (*e != '"')
				return NULL;
			const char *after = e + 1;

			while (*after && isspace((unsigned char)*after))
				after++;
			if (depth == 1 && *after == ':' && (size_t)(e - s) == klen && memcmp(s, key, klen) == 0) {
				after++;
				while (*after && isspace((unsigned char)*after))
					after++;
				return after;
			}
			p = e + 1;
			continue;
		}
		if (*p == '{' || *p == '[')
			depth++;
		else if (*p == '}' || *p == ']') {
			depth--;
			if (depth <= 0)
				break;
		}
		p++;
	}
	return NULL;
}

static int json_get_str(const char *body, const char *key, char *out, size_t cap)
{
	const char *p = json_find_val(body, key);

	if (!p || *p != '"' || cap == 0)
		return 0;
	p++;
	size_t i = 0;

	while (*p && *p != '"' && i + 1 < cap) {
		if (*p == '\\')
			return 0;	/* disallow escapes in strict enum/identifier fields */
		out[i++] = *p++;
	}
	out[i] = '\0';
	return *p == '"';
}

static int json_get_i64(const char *body, const char *key, int64_t *out)
{
	const char *p = json_find_val(body, key);

	if (!p)
		return 0;
	if (*p == 'n')
		return 0;	/* null */
	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	char *end = NULL;

	errno = 0;
	long long v = strtoll(p, &end, 10);

	if (end == p || errno == ERANGE)
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}')
		return 0;
	*out = (int64_t)v;
	return 1;
}

static int json_get_double(const char *body, const char *key, double *out)
{
	const char *p = json_find_val(body, key);

	if (!p || (*p != '-' && !isdigit((unsigned char)*p)))
		return 0;
	char *end = NULL;

	errno = 0;
	double v = strtod(p, &end);

	if (end == p || errno == ERANGE || v != v || v > 1e15 || v < -1e15)
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}')
		return 0;
	*out = v;
	return 1;
}

static int json_get_bool(const char *body, const char *key, int *out)
{
	const char *p = json_find_val(body, key);

	if (!p)
		return 0;
	if (!strncmp(p, "true", 4) && (!p[4] || isspace((unsigned char)p[4]) || p[4] == ',' || p[4] == '}')) {
		*out = 1;
		return 1;
	}
	if (!strncmp(p, "false", 5) && (!p[5] || isspace((unsigned char)p[5]) || p[5] == ',' || p[5] == '}')) {
		*out = 0;
		return 1;
	}
	return 0;
}

/* Query `w1700k-gps status` or `w1700k-efr32 status` (cached 5s, forced after control actions). */
static void hw_switch_poll(const char *script, const char *key_prefix, struct gps_hw_state *g, int force)
{
	uint64_t now = now_ms();
	size_t klen = strlen(key_prefix);

	if (!script || access(script, X_OK) != 0) {
		g->available = 0;
		g->valid = 0;
		return;
	}
	if (!force && g->valid && now - g->last_sample_ms < 5000u)
		return;

	g->last_sample_ms = now;
	g->available = 1;

	int pfd[2];

	if (pipe2(pfd, O_CLOEXEC) != 0)
		return;
	pid_t pid = fork();

	if (pid < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return;
	}
	if (pid == 0) {
		int dn = open("/dev/null", O_RDONLY);

		if (dn >= 0) {
			if (dn != STDIN_FILENO) {
				dup2(dn, STDIN_FILENO);
				close(dn);
			}
		}
		dup2(pfd[1], STDOUT_FILENO);
		dup2(pfd[1], STDERR_FILENO);
		close(pfd[0]);
		close(pfd[1]);
		char *argv[3] = { (char *)script, "status", NULL };

		execv(script, argv);
		_exit(127);
	}
	close(pfd[1]);
	char buf[256];
	size_t used = 0;

	while (used + 1 < sizeof(buf)) {
		ssize_t n = read(pfd[0], buf + used, sizeof(buf) - 1 - used);

		if (n <= 0)
			break;
		used += (size_t)n;
	}
	buf[used] = '\0';
	close(pfd[0]);
	int st = 0;

	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		g->available = 0;
		g->valid = 0;
		return;
	}
	snprintf(g->gps, sizeof(g->gps), "off");
	snprintf(g->start, sizeof(g->start), "off");
	snprintf(g->port, sizeof(g->port), "off");
	char *save = NULL;

	for (char *tok = strtok_r(buf, " \t\r\n", &save); tok; tok = strtok_r(NULL, " \t\r\n", &save)) {
		if (!strncmp(tok, key_prefix, klen))
			snprintf(g->gps, sizeof(g->gps), "%s", tok + klen);
		else if (!strncmp(tok, "start=", 6))
			snprintf(g->start, sizeof(g->start), "%s", tok + 6);
		else if (!strncmp(tok, "port=", 5))
			snprintf(g->port, sizeof(g->port), "%s", tok + 5);
	}
	g->valid = 1;
}

static void gps_hw_poll(struct hub_server *h, int force)
{
	hw_switch_poll(h->cfg.gps_script, "gps=", &h->gps_hw, force);
}

static void efr32_hw_poll(struct hub_server *h, int force)
{
	hw_switch_poll(h->cfg.efr32_script, "efr32=", &h->efr32_hw, force);
}

/* ---- /proc scanner (skipping zombies), JSON reader, atomic file writer ----------------------- */

static int pid_is_zombie(long pid)
{
	char path[64], buf[512];
	FILE *f;

	snprintf(path, sizeof(path), "/proc/%ld/stat", pid);
	f = fopen(path, "r");
	if (!f)
		return 1;
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);

	fclose(f);
	buf[n] = '\0';
	const char *rp = strrchr(buf, ')');

	if (!rp || rp[1] != ' ' || !rp[2])
		return 1;
	return rp[2] == 'Z' || rp[2] == 'X' || rp[2] == 'x';
}

/* Scan /proc once and populate `out_running[0..count-1]` for each daemon basename in `names`. */
static void scan_running_procs_skip(const char *const *names, int count, int *out_running, pid_t skip_pid)
{
	for (int i = 0; i < count; i++)
		out_running[i] = 0;
	DIR *dir = opendir("/proc");

	if (!dir)
		return;
	pid_t self = getpid();
	struct dirent *de;
	int remaining = count;

	while (remaining > 0 && (de = readdir(dir)) != NULL) {
		if (!isdigit((unsigned char)de->d_name[0]))
			continue;
		char *end = NULL;
		long pid = strtol(de->d_name, &end, 10);

		if (!end || *end != '\0' || pid <= 0 || (pid_t)pid == self ||
		    (skip_pid > 0 && (pid_t)pid == skip_pid))
			continue;
		char path[64], comm[64] = "", cmd[256] = "";
		const char *cmd_base = NULL;
		size_t comm_len = 0;
		FILE *f;

		snprintf(path, sizeof(path), "/proc/%ld/comm", pid);
		f = fopen(path, "r");
		if (f) {
			if (fgets(comm, sizeof(comm), f)) {
				comm_len = strlen(comm);
				while (comm_len > 0 && (comm[comm_len - 1] == '\n' || comm[comm_len - 1] == '\r'))
					comm[--comm_len] = '\0';
			}
			fclose(f);
		}
		int need_cmdline = 0;

		for (int i = 0; i < count; i++) {
			if (out_running[i])
				continue;
			if (comm_len > 0 && strcmp(comm, names[i]) == 0)
				continue;
			if (comm_len == 0 || comm_len >= 15 || strncmp(comm, "qemu-", 5) == 0)
				need_cmdline = 1;
		}
		if (need_cmdline) {
			snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
			f = fopen(path, "rb");
			if (f) {
				size_t n = fread(cmd, 1, sizeof(cmd) - 1, f);

				fclose(f);
				if (n > 0) {
					cmd[n] = '\0';
					const char *sl = strrchr(cmd, '/');

					cmd_base = sl ? sl + 1 : cmd;
				}
			}
		}
		int zchecked = 0, dead = 0;

		for (int i = 0; i < count; i++) {
			if (out_running[i])
				continue;
			if ((comm_len > 0 && strcmp(comm, names[i]) == 0) ||
			    (cmd_base && strcmp(cmd_base, names[i]) == 0)) {
				if (!zchecked) {
					dead = pid_is_zombie(pid);
					zchecked = 1;
				}
				if (!dead) {
					out_running[i] = 1;
					remaining--;
				}
			}
		}
	}
	closedir(dir);
}

static void scan_running_procs(const char *const *names, int count, int *out_running)
{
	scan_running_procs_skip(names, count, out_running, (pid_t)-1);
}

/* Minimal structural JSON balance/string verifier so untrusted or truncated files can never
 * break /api/services JSON framing. Returns 1 if `buf[0..n-1]` is a balanced JSON object. */
static int json_object_balanced(const char *buf, size_t n)
{
	if (n < 2 || buf[0] != '{' || buf[n - 1] != '}')
		return 0;
	int depth = 0, in_str = 0, esc = 0;

	for (size_t i = 0; i < n; i++) {
		unsigned char ch = (unsigned char)buf[i];

		if (ch == 0)
			return 0;
		if (in_str) {
			if (esc)
				esc = 0;
			else if (ch == '\\')
				esc = 1;
			else if (ch == '"')
				in_str = 0;
			else if (ch < 0x20)
				return 0;
			continue;
		}
		if (ch == '"') {
			in_str = 1;
		} else if (ch == '{' || ch == '[') {
			depth++;
		} else if (ch == '}' || ch == ']') {
			depth--;
			if (depth < 0)
				return 0;
			if (depth == 0 && i + 1 != n)
				return 0;
		}
	}
	return depth == 0 && !in_str;
}

/* Read a complete JSON object file into `buf` (trimmed). Rejects truncated or malformed files. */
static int read_json_object_file(const char *path, char *buf, size_t cap)
{
	if (!path || cap < 4)
		return 0;
	FILE *f = fopen(path, "rb");

	if (!f)
		return 0;
	size_t n = fread(buf, 1, cap - 1, f);
	int extra = fgetc(f);
	int io_err = ferror(f);

	fclose(f);
	if (io_err || extra != EOF)
		return 0;	/* truncated or read error */
	if (memchr(buf, '\0', n) != NULL)
		return 0;	/* embedded NUL */
	buf[n] = '\0';
	while (n > 0 && isspace((unsigned char)buf[n - 1]))
		buf[--n] = '\0';
	size_t lead = 0;

	while (lead < n && isspace((unsigned char)buf[lead]))
		lead++;
	if (lead > 0) {
		n -= lead;
		memmove(buf, buf + lead, n + 1);
	}
	return json_object_balanced(buf, n);
}

static int file_exists(const char *dir, const char *name)
{
	char path[PATH_MAX];
	struct stat st;

	if (!dir || !name)
		return 0;
	if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path))
		return 0;
	return stat(path, &st) == 0;
}

static int write_file_atomic(const char *path, const char *text)
{
	char tmp[PATH_MAX];
	FILE *f;
	int n;

	if (!path)
		return -1;
	n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	if (n < 0 || (size_t)n >= sizeof(tmp))
		return -1;
	f = fopen(tmp, "w");
	if (!f)
		return -1;
	int err = (fputs(text, f) == EOF) || ferror(f);
	int cerr = fclose(f);

	if (err || cerr != 0) {
		unlink(tmp);
		return -1;
	}
	return rename(tmp, path) == 0 ? 0 : -1;
}

static void write_hub_status(struct hub_server *h)
{
	if (!h->cfg.status_file)
		return;
	char sbuf[192];

	if (h->listener >= 0) {
		snprintf(sbuf, sizeof(sbuf), "{\"state\":\"listening\",\"listen\":\"%s:%d\"}\n",
			 h->cfg.listen, h->bound_port);
	} else {
		snprintf(sbuf, sizeof(sbuf), "{\"state\":\"binding\",\"listen\":\"%s:%d\"}\n",
			 h->cfg.listen, h->cfg.port);
	}
	write_file_atomic(h->cfg.status_file, sbuf);
}

/* ---- HTTP response helpers ------------------------------------------------------------------- */

static void close_client(struct hub_server *h, int idx)
{
	struct http_client *c = &h->clients[idx];

	if (h->job.active && h->job.client_idx == idx)
		h->job.client_idx = -1;
	if (c->up_fd >= 0) {
		close(c->up_fd);
		c->up_fd = -1;
	}
	free(c->up_req);
	c->up_req = NULL;
	free(c->up_buf);
	c->up_buf = NULL;
	free(c->resp_heap);
	c->resp_heap = NULL;
	close(c->fd);
	c->fd = -1;
}

static void set_response_ex(struct http_client *c, int status, const char *status_text,
			    const char *ctype, const char *extra_hdr,
			    const uint8_t *body, size_t body_len)
{
	char hdr[640];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: %s\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-cache\r\n"
			    "Access-Control-Allow-Origin: *\r\n"
			    "%s"
			    "Connection: close\r\n\r\n",
			    status, status_text, ctype, body_len, extra_hdr ? extra_hdr : "");

	if (hlen < 0 || (size_t)hlen >= sizeof(hdr)) {
		c->resp_ptr = NULL;
		c->resp_len = 0;
		c->mode = CLI_RESP;
		c->mode_start_ms = now_ms();
		return;
	}
	uint8_t *buf = malloc((size_t)hlen + body_len);

	if (!buf) {
		c->resp_ptr = NULL;
		c->resp_len = 0;
		c->mode = CLI_RESP;
		c->mode_start_ms = now_ms();
		return;
	}
	memcpy(buf, hdr, (size_t)hlen);
	if (body_len > 0)
		memcpy(buf + hlen, body, body_len);
	free(c->resp_heap);
	c->resp_heap = buf;
	c->resp_ptr = buf;
	c->resp_len = (size_t)hlen + body_len;
	c->resp_sent = 0;
	c->mode = CLI_RESP;
	c->mode_start_ms = now_ms();
}

static void set_response(struct http_client *c, int status, const char *status_text,
			 const char *ctype, const uint8_t *body, size_t body_len)
{
	set_response_ex(c, status, status_text, ctype, NULL, body, body_len);
}

/* ---- Async fork/execv control script state machine ------------------------------------------- */

static void job_append_agg(struct action_job *j, const char *svc_id, const char *msg)
{
	struct sb sb;

	sb.buf = j->agg_out;
	sb.cap = sizeof(j->agg_out);
	sb.len = j->agg_used;
	sb.truncated = 0;
	if (sb.len > 0)
		sb_puts(&sb, "; ");
	sb_printf(&sb, "%s: %s", svc_id, (msg && msg[0]) ? msg : "failed");
	j->agg_used = sb.len;
}

static void touch_ota_confirmed(const struct hub_server *h)
{
	const char *path = h->cfg.ota_confirmed_file;

	if (!path || !path[0])
		return;
	int fd = open(path, O_WRONLY | O_CREAT | O_NOCTTY | O_CLOEXEC, 0644);

	if (fd >= 0)
		close(fd);
}

static void job_finish(struct hub_server *h)
{
	struct action_job *j = &h->job;
	int cidx = j->client_idx;

	j->active = 0;
	if (j->is_ota) {
		int already_settled = (j->any_fail != 0 &&
				       strstr(j->step_out, "nothing is staged") != NULL);

		if (j->any_fail == 0 || already_settled) {
			h->health.ota_pending = 0;
			h->health.ota_known = 1;
			touch_ota_confirmed(h);
		}
		if (already_settled)
			j->any_fail = 0;
		h->ota_probe.next_probe_ms = 0;
	}
	if (cidx < 0 || cidx >= HTTP_CLIENTS_MAX || h->clients[cidx].fd < 0)
		return;

	char resp[4096];
	struct sb sb;
	int rc = j->any_fail;
	const char *svc_name = j->is_override ? j->ov_svc :
		(j->is_ota ? "ota" : (j->is_gps ? "gps" : (j->is_efr32 ? "efr32" :
		(j->is_all ? "all" : h->cfg.svcs[j->svc_idx].id))));
	const char *out_text = j->is_all ? j->agg_out : j->step_out;

	if (j->is_gps)
		gps_hw_poll(h, 1);
	else if (j->is_efr32)
		efr32_hw_poll(h, 1);

	sb_init(&sb, resp, sizeof(resp));
	sb_printf(&sb, "{\"ok\":%s,\"service\":", rc == 0 ? "true" : "false");
	sb_put_json_str(&sb, svc_name);
	sb_puts(&sb, ",\"action\":");
	sb_put_json_str(&sb, j->cmd);
	if (j->is_handoff) {
		if (j->handoff_have_freq)
			sb_printf(&sb, ",\"freq_mhz\":%.3f", j->handoff_freq_mhz);
		else
			sb_puts(&sb, ",\"freq_mhz\":null");
		sb_puts(&sb, ",\"band\":");
		if (j->handoff_band[0])
			sb_put_json_str(&sb, j->handoff_band);
		else
			sb_puts(&sb, "null");
		sb_printf(&sb, ",\"overrides_written\":%d,\"redirect_url\":",
			  j->handoff_overrides_written);
		sb_put_json_str(&sb, j->handoff_redirect);
		sb_printf(&sb, ",\"spa_port\":%d", j->handoff_spa_port);
	}
	sb_printf(&sb, ",\"exit_code\":%d,\"output\":", rc);
	sb_put_json_str(&sb, out_text);
	sb_puts(&sb, "}\n");
	if (sb.truncated) {
		sb_init(&sb, resp, sizeof(resp));
		sb_printf(&sb, "{\"ok\":%s,\"service\":\"%s\",\"action\":\"%s\",\"exit_code\":%d,\"output\":\"(output truncated)\"}\n",
			  rc == 0 ? "true" : "false", svc_name, j->cmd, rc);
	}
	set_response(&h->clients[cidx], rc == 0 ? 200 : 500,
		     rc == 0 ? "OK" : "Internal Server Error",
		     "application/json", (const uint8_t *)sb.buf, sb.len);
}

static int job_spawn_step(struct hub_server *h)
{
	struct action_job *j = &h->job;

	j->step_out[0] = '\0';
	j->step_used = 0;
	j->pid = -1;
	j->pipe_fd = -1;

	while (j->is_all && j->svc_idx < NUM_SERVICES &&
	       access(h->cfg.svcs[j->svc_idx].script, X_OK) != 0)
		j->svc_idx++;
	if (j->is_all && j->svc_idx >= NUM_SERVICES) {
		job_finish(h);
		return 0;
	}

	const char *script = j->is_override ? h->cfg.overrides_script :
		(j->is_ota ? h->cfg.ota_script :
		(j->is_gps ? h->cfg.gps_script : (j->is_efr32 ? h->cfg.efr32_script : h->cfg.svcs[j->svc_idx].script)));

	if (!script || access(script, X_OK) != 0) {
		snprintf(j->step_out, sizeof(j->step_out), "%s: %s", script ? script : "(null)", strerror(errno));
		j->any_fail = -1;
		if (j->is_all) {
			job_append_agg(j, h->cfg.svcs[j->svc_idx].id, j->step_out);
			j->svc_idx++;
			return job_spawn_step(h);
		}
		job_finish(h);
		return 0;
	}

	int pfd[2];

	if (pipe2(pfd, O_CLOEXEC) != 0) {
		snprintf(j->step_out, sizeof(j->step_out), "pipe: %s", strerror(errno));
		j->any_fail = -1;
		job_finish(h);
		return 0;
	}

	pid_t pid = fork();

	if (pid < 0) {
		int e = errno;

		close(pfd[0]);
		close(pfd[1]);
		snprintf(j->step_out, sizeof(j->step_out), "fork: %s", strerror(e));
		j->any_fail = -1;
		job_finish(h);
		return 0;
	}
	if (pid == 0) {
		setpgid(0, 0);
		signal(SIGPIPE, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		signal(SIGTERM, SIG_DFL);
		signal(SIGHUP, SIG_DFL);
		int devnull = open("/dev/null", O_RDONLY);

		if (devnull >= 0) {
			if (devnull != STDIN_FILENO) {
				dup2(devnull, STDIN_FILENO);
				close(devnull);
			}
		}
		if (pfd[1] != STDOUT_FILENO)
			dup2(pfd[1], STDOUT_FILENO);
		if (pfd[1] != STDERR_FILENO)
			dup2(pfd[1], STDERR_FILENO);
		if (pfd[0] > 2)
			close(pfd[0]);
		if (pfd[1] > 2)
			close(pfd[1]);
		char *argv[5] = { (char *)script, (char *)j->cmd, (char *)j->arg2,
				  j->arg2 ? (char *)j->arg3 : NULL, NULL };

		execv(script, argv);
		_exit(127);
	}
	(void)setpgid(pid, pid);
	close(pfd[1]);
	int fl = fcntl(pfd[0], F_GETFL, 0);

	if (fl >= 0)
		fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
	j->pid = pid;
	j->pipe_fd = pfd[0];
	j->step_deadline_ms = now_ms() + SCRIPT_TIMEOUT_MS;
	return 1;
}

static void job_drain_pipe(struct action_job *j)
{
	if (j->pipe_fd < 0)
		return;
	for (;;) {
		char tmp[256];
		ssize_t n = read(j->pipe_fd, tmp, sizeof(tmp));

		if (n > 0) {
			size_t room = sizeof(j->step_out) - 1 - j->step_used;
			size_t take = (size_t)n < room ? (size_t)n : room;

			if (take > 0) {
				memcpy(j->step_out + j->step_used, tmp, take);
				j->step_used += take;
				j->step_out[j->step_used] = '\0';
			}
		} else if (n == 0) {
			close(j->pipe_fd);
			j->pipe_fd = -1;
			break;
		} else {
			if (errno == EINTR)
				continue;
			break;	/* EAGAIN */
		}
	}
}

static void job_abort(struct hub_server *h)
{
	struct action_job *j = &h->job;

	if (!j->active)
		return;
	if (j->pid > 0) {
		kill(-j->pid, SIGKILL);
		int st = 0;

		while (waitpid(j->pid, &st, 0) < 0 && errno == EINTR)
			;
		j->pid = -1;
	}
	if (j->pipe_fd >= 0) {
		close(j->pipe_fd);
		j->pipe_fd = -1;
	}
	j->active = 0;
}

static void job_step(struct hub_server *h, uint64_t now)
{
	struct action_job *j = &h->job;

	if (!j->active || j->pid <= 0)
		return;
	job_drain_pipe(j);

	int status = 0;
	pid_t w = waitpid(j->pid, &status, WNOHANG);
	int rc = 0;
	int done = 0;

	if (w == j->pid) {
		job_drain_pipe(j);
		if (j->pipe_fd >= 0) {
			close(j->pipe_fd);
			j->pipe_fd = -1;
		}
		j->pid = -1;
		rc = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
		done = 1;
	} else if (now >= j->step_deadline_ms) {
		kill(-j->pid, SIGKILL);
		while (waitpid(j->pid, &status, 0) < 0 && errno == EINTR)
			;
		if (j->pipe_fd >= 0) {
			close(j->pipe_fd);
			j->pipe_fd = -1;
		}
		j->pid = -1;
		snprintf(j->step_out, sizeof(j->step_out), "timed out after %d ms", SCRIPT_TIMEOUT_MS);
		j->step_used = strlen(j->step_out);
		rc = -1;
		done = 1;
	}
	if (!done)
		return;

	while (j->step_used > 0 && (j->step_out[j->step_used - 1] == '\n' || j->step_out[j->step_used - 1] == '\r'))
		j->step_out[--j->step_used] = '\0';

	if (j->is_all) {
		if (rc != 0) {
			j->any_fail = rc;
			job_append_agg(j, h->cfg.svcs[j->svc_idx].id, j->step_out);
		}
		j->svc_idx++;
		job_spawn_step(h);
	} else {
		j->any_fail = rc;
		job_finish(h);
	}
}

/* ---- 5-second /proc/stat & /proc/loadavg CPU meter ------------------------------------------- */

static int parse_cpu_line(const char *p, struct cpu_ticks *out)
{
	unsigned long long v[10] = { 0 };
	int n = sscanf(p, "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
		       &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9]);

	if (n < 4)
		return 0;
	uint64_t total = 0;

	for (int i = 0; i < n; i++)
		total += (uint64_t)v[i];
	/* idle (v[3]) + iowait (v[4] if present) */
	uint64_t idle = (uint64_t)v[3] + (n >= 5 ? (uint64_t)v[4] : 0ull);

	out->total = total;
	out->idle = idle;
	return 1;
}

static double calc_cpu_pct(struct cpu_ticks prev, struct cpu_ticks cur)
{
	if (cur.total <= prev.total)
		return 0.0;
	uint64_t dt = cur.total - prev.total;
	uint64_t di = cur.idle >= prev.idle ? (cur.idle - prev.idle) : 0ull;

	if (di > dt)
		di = dt;
	double pct = 100.0 * (double)(dt - di) / (double)dt;

	if (pct < 0.0)
		pct = 0.0;
	if (pct > 100.0)
		pct = 100.0;
	return pct;
}

static void cpu_meter_sample(struct cpu_meter *m, uint64_t now)
{
	FILE *f = fopen("/proc/stat", "r");

	if (!f)
		return;
	struct cpu_ticks cur_all = { 0, 0 };
	struct cpu_ticks cur_core[MAX_CPUS];
	int have_all = 0, ncpus = 0;
	char line[256];

	memset(cur_core, 0, sizeof(cur_core));
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "cpu ", 4) == 0) {
			have_all = parse_cpu_line(line + 4, &cur_all);
		} else if (strncmp(line, "cpu", 3) == 0 && isdigit((unsigned char)line[3])) {
			char *end = NULL;
			long idx = strtol(line + 3, &end, 10);

			if (end && *end == ' ' && idx >= 0 && idx < MAX_CPUS &&
			    parse_cpu_line(end + 1, &cur_core[idx])) {
				if ((int)idx + 1 > ncpus)
					ncpus = (int)idx + 1;
			}
		} else if (have_all) {
			break;
		}
	}
	fclose(f);
	if (!have_all)
		return;

	FILE *lf = fopen("/proc/loadavg", "r");

	if (lf) {
		double l1 = 0.0;

		if (fscanf(lf, "%lf", &l1) == 1) {
			m->load1 = l1;
			m->have_load = 1;
		}
		fclose(lf);
	}

	if (m->have_prev) {
		m->total_pct = calc_cpu_pct(m->prev_all, cur_all);
		int lim = ncpus < m->ncpus ? ncpus : m->ncpus;

		for (int i = 0; i < lim; i++)
			m->core_pct[i] = calc_cpu_pct(m->prev_core[i], cur_core[i]);
		m->ready = 1;
	}
	m->prev_all = cur_all;
	for (int i = 0; i < ncpus; i++)
		m->prev_core[i] = cur_core[i];
	m->ncpus = ncpus;
	m->have_prev = 1;
	m->last_sample_ms = now;
}

static void cpu_meter_tick(struct cpu_meter *m, uint64_t now)
{
	uint64_t interval = m->ready ? CPU_SAMPLE_MS : CPU_INIT_MS;

	if (!m->have_prev || (now >= m->last_sample_ms && now - m->last_sample_ms >= interval))
		cpu_meter_sample(m, now);
}

/* ---- 5-second hardware health & async non-blocking OTA probe --------------------------------- */

static int is_radio_service_idx(int idx)
{
	return idx >= 0 && idx < NUM_SERVICES &&
	       idx != SVC_SIGWATCH && idx != SVC_GPSVIEW && idx != SVC_ESB_VIDEO;
}

static int any_radio_service_active(const struct hub_server *h)
{
	const char *pnames[NUM_SERVICES + 2];
	int prun[NUM_SERVICES + 2];
	int n = 0;

	for (int i = 0; i < NUM_SERVICES; i++) {
		if (!is_radio_service_idx(i))
			continue;
		if (file_exists(h->cfg.svcs[i].run_dir, "wanted"))
			return 1;
		pnames[n++] = h->cfg.svcs[i].daemon;
	}
	pnames[n++] = "mt7996-stream";
	pnames[n++] = "mt7996-download";
	pid_t skip = h->thermal.reset_active ? h->thermal.reset_pid : (pid_t)-1;

	scan_running_procs_skip(pnames, n, prun, skip);
	for (int i = 0; i < n; i++) {
		if (prun[i])
			return 1;
	}
	return 0;
}

static const char *led_mode_str(int m)
{
	return m ? "tactical" : "sdr";
}

static int led_parse_mode_word(const char *v, int *out)
{
	if (!v || !out)
		return 0;
	if (!strcmp(v, "sdr")) {
		*out = 0;
		return 1;
	}
	if (!strcmp(v, "tactical")) {
		*out = 1;
		return 1;
	}
	return 0;
}

static void led_parse_mode_file(const char *path, int *mode)
{
	if (!path || !*path)
		return;
	FILE *f = fopen(path, "r");

	if (!f)
		return;
	char line[128];

	while (fgets(line, sizeof(line), f)) {
		char *s = line;

		while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
			s++;
		if (!*s || *s == '#')
			continue;
		char *e = s + strlen(s);

		while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n'))
			*--e = '\0';
		char *eq = strchr(s, '=');

		if (eq) {
			char *ke = eq;
			char *v = eq + 1;

			*eq = '\0';
			while (ke > s && (ke[-1] == ' ' || ke[-1] == '\t'))
				*--ke = '\0';
			if (strcmp(s, "LED_MODE") != 0)
				continue;
			while (*v == ' ' || *v == '\t')
				v++;
			e = v + strlen(v);
			while (e > v && (e[-1] == ' ' || e[-1] == '\t'))
				*--e = '\0';
			if (e - v >= 2 && ((v[0] == '"' && e[-1] == '"') ||
					   (v[0] == '\'' && e[-1] == '\''))) {
				v++;
				*--e = '\0';
			}
			led_parse_mode_word(v, mode);
		} else {
			led_parse_mode_word(s, mode);
		}
	}
	fclose(f);
}

static void led_load_mode(struct hub_server *h)
{
	int m = 0;

	led_parse_mode_file(h->cfg.led_etc_conf, &m);
	led_parse_mode_file(h->cfg.led_run_mode, &m);
	h->led_mode = m;
}

static int led_write_run_mode(const char *path, int mode)
{
	if (!path || !*path)
		return -1;
	const char *sl = strrchr(path, '/');

	if (sl && sl > path) {
		char dir[512];
		size_t dlen = (size_t)(sl - path);

		if (dlen < sizeof(dir)) {
			memcpy(dir, path, dlen);
			dir[dlen] = '\0';
			(void)mkdir(dir, 0755);
		}
	}
	char tmp[576];
	int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());

	if (tn < 0 || (size_t)tn >= sizeof(tmp))
		return -1;
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	if (fd < 0)
		return -1;
	char buf[32];
	int len = snprintf(buf, sizeof(buf), "%s\n", led_mode_str(mode));
	int ok = (len > 0 && (size_t)len < sizeof(buf) && write(fd, buf, (size_t)len) == (ssize_t)len);

	if (close(fd) != 0)
		ok = 0;
	if (!ok || rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

static void led_emit_hub_hint(struct hub_server *h)
{
	const char *dir = h->cfg.led_hints_dir;

	if (!dir || !*dir)
		return;
	char dst[512];
	int dn = snprintf(dst, sizeof(dst), "%s/hub", dir);

	if (dn < 0 || (size_t)dn >= sizeof(dst))
		return;
	if (!h->thermal.thermal_failsafe) {
		if (h->led_fault_hint_written) {
			unlink(dst);
			h->led_fault_hint_written = 0;
		}
		return;
	}
	(void)mkdir(dir, 0755);
	char tmp[576];
	int tn = snprintf(tmp, sizeof(tmp), "%s/.hub.tmp.%ld", dir, (long)getpid());

	if (tn < 0 || (size_t)tn >= sizeof(tmp))
		return;
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	if (fd < 0)
		return;
	char buf[64];
	double mono_s = (double)now_ms() / 1000.0;
	int len = snprintf(buf, sizeof(buf), "fault 5 %.3f 15.0\n", mono_s);
	int ok = (len > 0 && (size_t)len < sizeof(buf) && write(fd, buf, (size_t)len) == (ssize_t)len);

	if (close(fd) != 0)
		ok = 0;
	if (ok && rename(tmp, dst) == 0)
		h->led_fault_hint_written = 1;
	else
		unlink(tmp);
}

static void led_clear_hub_hint(struct hub_server *h)
{
	if (!h->led_fault_hint_written || !h->cfg.led_hints_dir || !*h->cfg.led_hints_dir)
		return;
	char dst[512];

	if (snprintf(dst, sizeof(dst), "%s/hub", h->cfg.led_hints_dir) < (int)sizeof(dst))
		unlink(dst);
	h->led_fault_hint_written = 0;
}

#define IDENTIFY_DEFAULT_S 60
#define IDENTIFY_MIN_S 1
#define IDENTIFY_MAX_S 300
#define IDENTIFY_SANITY_MS ((uint64_t)(IDENTIFY_MAX_S + 60) * 1000ull)
#define CALIBRATION_IDENTITY_BYTES 2048u

static void secure_wipe(void *ptr, size_t len)
{
	volatile unsigned char *p = (volatile unsigned char *)ptr;

	while (len--)
		*p++ = 0;
}

static int sanitize_serial_bytes(const unsigned char *raw, size_t len, char *out, size_t cap)
{
	if (!raw || !out || cap < 2)
		return 0;
	out[0] = '\0';
	size_t i = 0;

	while (i < len && raw[i] != 0x00 && raw[i] != 0xff && (raw[i] == ' ' || raw[i] == '\t'))
		i++;
	size_t o = 0;

	while (i < len && raw[i] != 0x00 && raw[i] != 0xff && raw[i] != '\r' && raw[i] != '\n') {
		unsigned char ch = raw[i++];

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

static int read_unit_serial_file(const char *path, char *out, size_t cap)
{
	if (!out || cap < 2)
		return 0;
	out[0] = '\0';
	if (!path || !*path)
		return 0;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return 0;
	unsigned char raw[128];
	size_t total = 0;

	while (total < sizeof(raw)) {
		ssize_t n = read(fd, raw + total, sizeof(raw) - total);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		total += (size_t)n;
	}
	close(fd);
	int ok = sanitize_serial_bytes(raw, total, out, cap);

	secure_wipe(raw, sizeof(raw));
	return ok;
}

/* Read-only fallback for real W1700K hardware where U-Boot unsets serial_number instead of
 * exporting /proc/device-tree/chosen/w1700k,serial: scan /proc/mtd for "calibration", open
 * /dev/mtdXro strictly O_RDONLY (zero NAND writes), read the 0x800-byte identity window,
 * extract only serial_number=<val>, and wipe the buffer immediately. */
static int read_unit_serial_mtd(const char *proc_mtd, const char *mtd_dir, char *out, size_t cap)
{
	if (!out || cap < 2)
		return 0;
	out[0] = '\0';
	if (!proc_mtd || !*proc_mtd || !mtd_dir || !*mtd_dir)
		return 0;

	FILE *f = fopen(proc_mtd, "r");

	if (!f)
		return 0;
	char mtd_num[8] = "";
	char line[256];

	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "mtd", 3) != 0 || !isdigit((unsigned char)line[3]))
			continue;
		const char *p = line + 3;
		size_t dlen = 0;

		while (isdigit((unsigned char)p[dlen]) && dlen + 1 < sizeof(mtd_num))
			dlen++;
		if (dlen == 0 || p[dlen] != ':')
			continue;
		const char *q = strstr(p + dlen + 1, "\"calibration\"");

		if (!q)
			continue;
		char after = q[13];

		if (after != '\0' && after != '\n' && after != '\r' && after != ' ' && after != '\t')
			continue;
		memcpy(mtd_num, p, dlen);
		mtd_num[dlen] = '\0';
		break;
	}
	fclose(f);
	if (!mtd_num[0])
		return 0;

	char dev_path[512];
	int dn = snprintf(dev_path, sizeof(dev_path), "%s/mtd%sro", mtd_dir, mtd_num);

	if (dn < 0 || (size_t)dn >= sizeof(dev_path))
		return 0;
	int fd = open(dev_path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return 0;
	unsigned char raw[CALIBRATION_IDENTITY_BYTES];
	size_t total = 0;

	while (total < sizeof(raw)) {
		ssize_t n = read(fd, raw + total, sizeof(raw) - total);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		total += (size_t)n;
	}
	close(fd);

	int found = 0;
	size_t pos = 0;

	while (pos < total) {
		if (raw[pos] == 0xff)
			break;
		if (raw[pos] == '\r' || raw[pos] == '\n' || raw[pos] == '\0') {
			pos++;
			continue;
		}
		size_t line_start = pos;

		while (pos < total && raw[pos] != '\r' && raw[pos] != '\n' &&
		       raw[pos] != '\0' && raw[pos] != 0xff)
			pos++;
		size_t ls = line_start;

		while (ls < pos && (raw[ls] == ' ' || raw[ls] == '\t'))
			ls++;
		if (pos - ls > 14 && memcmp(raw + ls, "serial_number=", 14) == 0) {
			if (sanitize_serial_bytes(raw + ls + 14, pos - (ls + 14), out, cap)) {
				found = 1;
				break;
			}
		}
	}
	secure_wipe(raw, sizeof(raw));
	return found;
}

static void load_unit_serial(struct hub_server *h)
{
	h->have_serial = 0;
	h->unit_serial[0] = '\0';
	if (read_unit_serial_file(h->cfg.serial_file, h->unit_serial, sizeof(h->unit_serial)) ||
	    read_unit_serial_mtd(h->cfg.proc_mtd, h->cfg.mtd_dir, h->unit_serial, sizeof(h->unit_serial)))
		h->have_serial = 1;
}

static int led_identify_read_remaining(const char *path, uint64_t now)
{
	struct stat st;
	char buf[64];

	if (!path || !*path)
		return 0;
	if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
		return 0;
	FILE *f = fopen(path, "r");

	if (!f)
		return 0;
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);

	fclose(f);
	buf[n] = '\0';
	const char *p = buf;

	while (*p == ' ' || *p == '\t')
		p++;
	if (*p < '0' || *p > '9') {
		unlink(path);
		return 0;
	}
	char *end = NULL;

	errno = 0;
	unsigned long long v = strtoull(p, &end, 10);

	if (end == p || errno == ERANGE || v == 0) {
		unlink(path);
		return 0;
	}
	while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')
		end++;
	if (*end != '\0') {
		unlink(path);
		return 0;
	}
	uint64_t until_ms = (uint64_t)v;

	if (now >= until_ms || (until_ms - now) > IDENTIFY_SANITY_MS) {
		unlink(path);
		return 0;
	}
	uint64_t rem_s = (until_ms - now + 999ull) / 1000ull;

	if (rem_s > (uint64_t)IDENTIFY_MAX_S)
		rem_s = (uint64_t)IDENTIFY_MAX_S;
	return (int)rem_s;
}

static int led_identify_write_until(const char *path, uint64_t until_ms)
{
	if (!path || !*path)
		return -1;
	const char *sl = strrchr(path, '/');

	if (sl && sl > path) {
		char dir[512];
		size_t dlen = (size_t)(sl - path);

		if (dlen < sizeof(dir)) {
			memcpy(dir, path, dlen);
			dir[dlen] = '\0';
			(void)mkdir(dir, 0755);
		}
	}
	char tmp[576];
	int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());

	if (tn < 0 || (size_t)tn >= sizeof(tmp))
		return -1;
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	if (fd < 0)
		return -1;
	char buf[32];
	int len = snprintf(buf, sizeof(buf), "%llu\n", (unsigned long long)until_ms);
	int ok = (len > 0 && (size_t)len < sizeof(buf) && write(fd, buf, (size_t)len) == (ssize_t)len);

	if (close(fd) != 0)
		ok = 0;
	if (!ok || rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

static int led_identify_clear(const char *path)
{
	if (!path || !*path)
		return -1;
	if (unlink(path) != 0 && errno != ENOENT)
		return -1;
	return 0;
}

static void triband_occ_poll(struct hub_server *h, uint64_t now, uint64_t min_iv_ms)
{
	if (h->thermal.radio_eco_sleep || h->thermal.reset_active) {
		h->triband_occ.available = 0;
		return;
	}
	if (h->triband_last_ms && now >= h->triband_last_ms && now - h->triband_last_ms < min_iv_ms)
		return;
	h->triband_last_ms = now ? now : 1u;
	(void)triband_occ_read_device(h->cfg.radio_dev, &h->triband_tracker, &h->triband_occ);
}

static void health_tick(struct hub_server *h, uint64_t now)
{
	uint64_t iv = h->cfg.health_interval_ms ? h->cfg.health_interval_ms : HEALTH_SAMPLE_MS;

	if (!h->health.sampled ||
	    (now >= h->health.last_sample_ms && now - h->health.last_sample_ms >= iv)) {
		health_sample(&h->cfg.health, &h->health, now);
		thermal_step_fan(&h->thermal, h->cfg.health.hwmon_dir,
				 h->health.have_temp, h->health.temp_c);
		led_emit_hub_hint(h);
		thermal_eco_tick(&h->thermal, any_radio_service_active(h), h->job.active,
				 h->cfg.state_file, h->cfg.reset_bin, h->cfg.radio_dev, now);
		triband_occ_poll(h, now, 1000u);
	} else if (h->thermal.reset_active) {
		thermal_eco_tick(&h->thermal, any_radio_service_active(h), h->job.active,
				 h->cfg.state_file, h->cfg.reset_bin, h->cfg.radio_dev, now);
	}
}

static void ota_probe_drain(struct ota_probe *p)
{
	if (p->pipe_fd < 0)
		return;
	for (;;) {
		char tmp[256];
		ssize_t n = read(p->pipe_fd, tmp, sizeof(tmp));

		if (n > 0) {
			size_t room = sizeof(p->out) - 1 - p->used;
			size_t take = (size_t)n < room ? (size_t)n : room;

			if (take > 0) {
				memcpy(p->out + p->used, tmp, take);
				p->used += take;
				p->out[p->used] = '\0';
			}
		} else if (n == 0) {
			close(p->pipe_fd);
			p->pipe_fd = -1;
			break;
		} else {
			if (errno == EINTR)
				continue;
			break;	/* EAGAIN */
		}
	}
}

static void ota_probe_abort(struct hub_server *h)
{
	struct ota_probe *p = &h->ota_probe;

	if (!p->active)
		return;
	if (p->pid > 0) {
		kill(-p->pid, SIGKILL);
		int st = 0;

		while (waitpid(p->pid, &st, 0) < 0 && errno == EINTR)
			;
		p->pid = -1;
	}
	if (p->pipe_fd >= 0) {
		close(p->pipe_fd);
		p->pipe_fd = -1;
	}
	p->active = 0;
}

static void ota_probe_tick(struct hub_server *h, uint64_t now)
{
	struct ota_probe *p = &h->ota_probe;

	if (p->active) {
		ota_probe_drain(p);
		int status = 0;
		pid_t w = waitpid(p->pid, &status, WNOHANG);

		if (w == p->pid) {
			ota_probe_drain(p);
			if (p->pipe_fd >= 0) {
				close(p->pipe_fd);
				p->pipe_fd = -1;
			}
			p->pid = -1;
			p->active = 0;
			if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
				h->health.ota_pending = health_parse_ota_status(p->out);
				h->health.ota_known = 1;
				p->next_probe_ms = now + (h->health.ota_pending ?
							  h->cfg.ota_poll_pending_ms :
							  h->cfg.ota_poll_idle_ms);
			} else {
				p->next_probe_ms = now + OTA_POLL_RETRY_MS;
			}
		} else if (now >= p->deadline_ms) {
			ota_probe_abort(h);
			p->next_probe_ms = now + OTA_POLL_RETRY_MS;
		}
		return;
	}

	if (!h->cfg.ota_script || access(h->cfg.ota_script, X_OK) != 0) {
		h->health.ota_pending = 0;
		h->health.ota_known = 0;
		p->next_probe_ms = now + h->cfg.ota_poll_idle_ms;
		return;
	}
	if (h->job.active || now < p->next_probe_ms)
		return;
	if (h->cfg.ota_confirmed_file && h->cfg.ota_confirmed_file[0] &&
	    access(h->cfg.ota_confirmed_file, F_OK) == 0) {
		h->health.ota_pending = 0;
		h->health.ota_known = 1;
		p->next_probe_ms = now + h->cfg.ota_poll_idle_ms;
		return;
	}
	if (h->cfg.durable_lock && h->cfg.durable_lock[0] &&
	    access(h->cfg.durable_lock, F_OK) == 0) {
		p->next_probe_ms = now + 2000u;
		return;
	}

	int pfd[2];

	if (pipe2(pfd, O_CLOEXEC) != 0) {
		p->next_probe_ms = now + OTA_POLL_RETRY_MS;
		return;
	}
	pid_t pid = fork();

	if (pid < 0) {
		close(pfd[0]);
		close(pfd[1]);
		p->next_probe_ms = now + OTA_POLL_RETRY_MS;
		return;
	}
	if (pid == 0) {
		setpgid(0, 0);
		signal(SIGPIPE, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		signal(SIGTERM, SIG_DFL);
		signal(SIGHUP, SIG_DFL);
		int dn = open("/dev/null", O_RDONLY);

		if (dn >= 0) {
			if (dn != STDIN_FILENO) {
				dup2(dn, STDIN_FILENO);
				close(dn);
			}
		}
		if (pfd[1] != STDOUT_FILENO)
			dup2(pfd[1], STDOUT_FILENO);
		if (pfd[1] != STDERR_FILENO)
			dup2(pfd[1], STDERR_FILENO);
		if (pfd[0] > 2)
			close(pfd[0]);
		if (pfd[1] > 2)
			close(pfd[1]);
		/* Strictly read-only status-ro: NEVER opens /durable or writes NAND. */
		char *argv[3] = { (char *)h->cfg.ota_script, "status-ro", NULL };

		execv(h->cfg.ota_script, argv);
		_exit(127);
	}
	(void)setpgid(pid, pid);
	close(pfd[1]);
	int fl = fcntl(pfd[0], F_GETFL, 0);

	if (fl >= 0)
		fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
	p->active = 1;
	p->pid = pid;
	p->pipe_fd = pfd[0];
	p->used = 0;
	p->out[0] = '\0';
	p->deadline_ms = now + OTA_PROBE_TIMEOUT_MS;
}

/* ---- JSON status assembly -------------------------------------------------------------------- */

static int build_services_json(struct hub_server *h, char *buf, size_t cap)
{
	struct sb sb;
	char *radio_json = h->radio_buf;
	char *svc_json = h->svc_buf;

	if (!radio_json || !svc_json)
		return 0;
	int have_radio = read_json_object_file(h->cfg.state_file, radio_json, 16384);
	const char *pnames[NUM_SERVICES + 1];
	int prun[NUM_SERVICES + 1];

	for (int i = 0; i < NUM_SERVICES; i++)
		pnames[i] = h->cfg.svcs[i].daemon;
	pnames[NUM_SERVICES] = "mt7996-stream";
	scan_running_procs(pnames, NUM_SERVICES + 1, prun);

	int stream_proc = prun[NUM_SERVICES];
	int sdrd_proc = prun[SVC_SDR];
	int host_stream = stream_proc && !sdrd_proc;
	const char *active_id = NULL;

	sb_init(&sb, buf, cap);
	sb_printf(&sb, "{\"listen\":\"%s:%d\",\"busy\":%s,\"host_stream\":%s,\"radio\":%s,\"services\":[",
		  h->cfg.listen, h->bound_port, h->job.active ? "true" : "false",
		  host_stream ? "true" : "false", have_radio ? radio_json : "null");

	int emitted = 0;
	int64_t now_epoch = (int64_t)time(NULL);

	for (int i = 0; i < NUM_SERVICES; i++) {
		const struct service_cfg *sc = &h->cfg.svcs[i];
		/* Optional --with-tx service is omitted from RX-only images where w1700k-tx is absent. */
		if (i == SVC_TX && (!sc->script || access(sc->script, X_OK) != 0))
			continue;
		char fpath[PATH_MAX];
		int running = (i == SVC_SDR) ? (sdrd_proc || stream_proc) : prun[i];
		int held = file_exists(sc->run_dir, "hold");
		int wanted = file_exists(sc->run_dir, "wanted");
		int has_status = 0;
		char state[32] = "not running";

		if (running && sc->run_dir &&
		    snprintf(fpath, sizeof(fpath), "%s/status.json", sc->run_dir) < (int)sizeof(fpath) &&
		    read_json_object_file(fpath, svc_json, SVC_JSON_MAX))
			has_status = 1;

		if (running) {
			if (!has_status || !json_get_str(svc_json, "state", state, sizeof(state)))
				snprintf(state, sizeof(state), i == SVC_SDR ? "streaming" : "running");
			if (!active_id && i != SVC_ESB_VIDEO && i != SVC_SIGWATCH && i != SVC_GPSVIEW)
				active_id = sc->id;
		} else if (held) {
			snprintf(state, sizeof(state), "stopped");
		} else if (wanted) {
			snprintf(state, sizeof(state), "starting");
			if (!active_id && i != SVC_ESB_VIDEO && i != SVC_SIGWATCH && i != SVC_GPSVIEW)
				active_id = sc->id;
		} else {
			snprintf(state, sizeof(state), "not running");
		}

		if (emitted++ > 0)
			sb_puts(&sb, ",");
		sb_puts(&sb, "{\"id\":");
		sb_put_json_str(&sb, sc->id);
		sb_puts(&sb, ",\"name\":");
		sb_put_json_str(&sb, sc->name);
		sb_puts(&sb, ",\"daemon\":");
		sb_put_json_str(&sb, sc->daemon);
		sb_puts(&sb, ",\"description\":");
		sb_put_json_str(&sb, sc->description);
		sb_puts(&sb, ",\"state\":");
		sb_put_json_str(&sb, state);
		struct svc_restart_info ri;

		logs_read_restarts(h->cfg.logs_dir, sc->id, now_epoch, &ri);
		sb_printf(&sb, ",\"running\":%s,\"held\":%s,\"wanted\":%s,"
			  "\"spa_port\":%d,\"pcap_port\":%d,\"restarts\":%llu,\"crash_loop\":%s,\"status\":%s",
			  running ? "true" : "false", held ? "true" : "false",
			  wanted ? "true" : "false", sc->spa_port, sc->pcap_port,
			  (unsigned long long)ri.restarts, ri.crash_loop ? "true" : "false",
			  has_status ? svc_json : "null");
		if (i == SVC_TX) {
			char ov_mode[16] = "loopback";
			int ov_band = 0;
			FILE *ovf = (sc->run_dir &&
				     snprintf(fpath, sizeof(fpath), "%s/override.conf", sc->run_dir) < (int)sizeof(fpath))
				    ? fopen(fpath, "r") : NULL;

			if (ovf) {
				char line[128];

				while (fgets(line, sizeof(line), ovf)) {
					if (strncmp(line, "TX_MODE=", 8) == 0) {
						char *v = line + 8;
						size_t n = strcspn(v, "\r\n \t");

						if (n == 8 && strncmp(v, "loopback", 8) == 0)
							snprintf(ov_mode, sizeof(ov_mode), "loopback");
						else if (n == 7 && strncmp(v, "digital", 7) == 0)
							snprintf(ov_mode, sizeof(ov_mode), "digital");
						else if (n == 7 && strncmp(v, "antenna", 7) == 0)
							snprintf(ov_mode, sizeof(ov_mode), "antenna");
					} else if (strncmp(line, "TX_BAND=", 8) == 0) {
						int b = atoi(line + 8);

						if (b >= 0 && b <= 2)
							ov_band = b;
					}
				}
				fclose(ovf);
			}
			sb_puts(&sb, ",\"tx_cfg\":{\"mode\":");
			sb_put_json_str(&sb, ov_mode);
			sb_printf(&sb, ",\"band\":%d}", ov_band);
		}
		sb_puts(&sb, "}");
	}

	sb_puts(&sb, "],\"active\":");
	if (active_id)
		sb_put_json_str(&sb, active_id);
	else
		sb_puts(&sb, "null");
	sb_puts(&sb, ",\"system\":{");
	if (h->cpu.ready) {
		sb_printf(&sb, "\"cpu_pct\":%.1f,\"ncpus\":%d,\"cores\":[",
			  h->cpu.total_pct, h->cpu.ncpus);
		for (int i = 0; i < h->cpu.ncpus; i++) {
			if (i > 0)
				sb_puts(&sb, ",");
			sb_printf(&sb, "%.1f", h->cpu.core_pct[i]);
		}
		sb_puts(&sb, "]");
		if (h->cpu.have_load)
			sb_printf(&sb, ",\"load1\":%.2f", h->cpu.load1);
	} else {
		sb_puts(&sb, "\"cpu_pct\":null,\"ncpus\":0,\"cores\":[]");
	}
	sb_printf(&sb, ",\"sample_s\":%d", CPU_SAMPLE_MS / 1000);
	if (h->health.have_temp)
		sb_printf(&sb, ",\"temp_c\":%.1f", h->health.temp_c);
	else
		sb_puts(&sb, ",\"temp_c\":null");
	if (h->health.have_fan)
		sb_printf(&sb, ",\"fan_rpm\":%d", h->health.fan_rpm);
	else
		sb_puts(&sb, ",\"fan_rpm\":null");
	if (h->health.have_mem)
		sb_printf(&sb, ",\"mem_avail_mb\":%llu", (unsigned long long)h->health.mem_avail_mb);
	else
		sb_puts(&sb, ",\"mem_avail_mb\":null");
	if (h->health.have_work)
		sb_printf(&sb, ",\"work_free_mb\":%llu", (unsigned long long)h->health.work_free_mb);
	else
		sb_puts(&sb, ",\"work_free_mb\":null");
	if (h->health.have_eth1_mbps)
		sb_printf(&sb, ",\"eth1_mbps\":%d", h->health.eth1_mbps);
	else
		sb_puts(&sb, ",\"eth1_mbps\":null");
	if (h->health.have_eth1_mtu)
		sb_printf(&sb, ",\"eth1_mtu\":%d", h->health.eth1_mtu);
	else
		sb_puts(&sb, ",\"eth1_mtu\":null");
	sb_puts(&sb, ",\"interfaces\":[");
	for (int i = 0; i < h->health.iface_count; i++) {
		const struct net_iface_info *ni = &h->health.ifaces[i];

		if (i > 0)
			sb_puts(&sb, ",");
		sb_puts(&sb, "{\"name\":");
		sb_put_json_str(&sb, ni->name);
		sb_puts(&sb, ",\"state\":");
		sb_put_json_str(&sb, ni->state);
		sb_printf(&sb, ",\"carrier\":%d", ni->carrier);
		if (ni->speed_mbps >= 0)
			sb_printf(&sb, ",\"speed_mbps\":%d", ni->speed_mbps);
		else
			sb_puts(&sb, ",\"speed_mbps\":null");
		sb_puts(&sb, ",\"duplex\":");
		if (ni->duplex[0])
			sb_put_json_str(&sb, ni->duplex);
		else
			sb_puts(&sb, "null");
		sb_printf(&sb, ",\"mtu\":%d,\"ipv4\":", ni->mtu);
		if (ni->ipv4[0])
			sb_put_json_str(&sb, ni->ipv4);
		else
			sb_puts(&sb, "null");
		if (ni->internal)
			sb_puts(&sb, ",\"role\":\"dsa\",\"internal\":true");
		else
			sb_puts(&sb, ",\"internal\":false");
		sb_puts(&sb, "}");
	}
	sb_puts(&sb, "]");
	sb_puts(&sb, ",\"board\":");
	if (h->health.have_board)
		sb_put_json_str(&sb, h->health.board);
	else
		sb_puts(&sb, "null");
	sb_puts(&sb, ",\"serial\":");
	if (h->have_serial)
		sb_put_json_str(&sb, h->unit_serial);
	else
		sb_puts(&sb, "null");
	if (h->health.have_uptime)
		sb_printf(&sb, ",\"uptime_s\":%llu", (unsigned long long)h->health.uptime_s);
	else
		sb_puts(&sb, ",\"uptime_s\":null");
	led_load_mode(h);
	{
		int ident_rem = led_identify_read_remaining(h->cfg.led_identify_file, now_ms());

		sb_printf(&sb, ",\"ota_pending\":%s,\"fan_profile\":\"%s\",\"pwm_pct\":%d,"
			  "\"thermal_failsafe\":%s,\"idle_sleep_s\":%d,\"radio_eco_sleep\":%s,"
			  "\"led_mode\":\"%s\",\"identify_remaining_s\":%d}",
			  h->health.ota_pending ? "true" : "false",
			  thermal_profile_name(h->thermal.profile),
			  h->thermal.pwm_pct,
			  h->thermal.thermal_failsafe ? "true" : "false",
			  h->thermal.idle_sleep_s,
			  h->thermal.radio_eco_sleep ? "true" : "false",
			  led_mode_str(h->led_mode),
			  ident_rem);
	}
	gps_hw_poll(h, 0);
	if (h->gps_hw.available && h->gps_hw.valid) {
		sb_puts(&sb, ",\"gps_hw\":{\"available\":true,\"gps\":");
		sb_put_json_str(&sb, h->gps_hw.gps);
		sb_puts(&sb, ",\"start\":");
		sb_put_json_str(&sb, h->gps_hw.start);
		sb_puts(&sb, ",\"port\":");
		sb_put_json_str(&sb, h->gps_hw.port);
		sb_puts(&sb, "}");
	} else {
		sb_puts(&sb, ",\"gps_hw\":{\"available\":false}");
	}
	efr32_hw_poll(h, 0);
	if (h->efr32_hw.available && h->efr32_hw.valid) {
		sb_puts(&sb, ",\"efr32_hw\":{\"available\":true,\"efr32\":");
		sb_put_json_str(&sb, h->efr32_hw.gps);
		sb_puts(&sb, ",\"start\":");
		sb_put_json_str(&sb, h->efr32_hw.start);
		sb_puts(&sb, ",\"port\":");
		sb_put_json_str(&sb, h->efr32_hw.port);
		sb_puts(&sb, "}");
	} else {
		sb_puts(&sb, ",\"efr32_hw\":{\"available\":false}");
	}
	{
		char tb_json[2560];

		triband_occ_poll(h, now_ms(), 500u);
		triband_occ_format_json(&h->triband_occ, 16u, tb_json, sizeof(tb_json));
		sb_puts(&sb, ",\"triband_occ\":");
		sb_puts(&sb, tb_json);
	}
	sb_printf(&sb, ",\"requests\":%llu}\n", (unsigned long long)h->requests);

	if (sb.truncated)
		return 0;
	return (int)sb.len;
}

/* ---- Optional validated SDR launch override writer ------------------------------------------- */

static int valid_iface_name(const char *s);

static int write_sdr_override(const char *run_dir, const char *body, char *err, size_t err_cap)
{
	int64_t band = -1, rate = -1, lo_hz = -1, piece = -1, link_mbps = -1;
	char packing[16] = "", dst_ip[32] = "", iface[32] = "";
	int have_band = json_get_i64(body, "band", &band);
	int have_rate = json_get_i64(body, "rate", &rate);
	int have_lo = json_get_i64(body, "lo_hz", &lo_hz);
	int have_piece = json_get_i64(body, "piece", &piece);
	int have_link = json_get_i64(body, "link_mbps", &link_mbps);
	int have_pack = json_get_str(body, "packing", packing, sizeof(packing));
	int have_dst = json_get_str(body, "dst_ip", dst_ip, sizeof(dst_ip));
	int have_iface = json_get_str(body, "iface", iface, sizeof(iface));
	const char *link_raw = json_find_val(body, "link_mbps");
	const char *iface_raw = json_find_val(body, "iface");
	char path[PATH_MAX];

	if (link_raw && !have_link) {
		if (!strncmp(link_raw, "null", 4)) {
			have_link = 1;
			link_mbps = 0;
		} else {
			snprintf(err, err_cap, "link_mbps must be 0 or 10..100000");
			return -1;
		}
	}
	if (iface_raw && !have_iface) {
		if (!strncmp(iface_raw, "null", 4)) {
			have_iface = 1;
			iface[0] = '\0';
		} else {
			snprintf(err, err_cap, "iface must be a valid interface name");
			return -1;
		}
	}

	if (snprintf(path, sizeof(path), "%s/override.conf", run_dir) >= (int)sizeof(path))
		return -1;
	if (!have_band && !have_rate && !have_lo && !have_piece && !have_link &&
	    !have_pack && !have_dst && !have_iface) {
		/* Preserve any override.conf saved via /api/config/sdr or restored from /durable. */
		return 0;
	}
	if (have_band && (band < 0 || band > 2)) {
		snprintf(err, err_cap, "band must be 0, 1, or 2");
		return -1;
	}
	if (have_rate && rate != 40 && rate != 80 && rate != 160 && rate != 320) {
		snprintf(err, err_cap, "rate must be 40, 80, 160, or 320");
		return -1;
	}
	if (have_lo) {
		if (lo_hz < 2070000000ll || lo_hz > 8000000000ll ||
		    (lo_hz > 2750000000ll && lo_hz < 4640000000ll)) {
			snprintf(err, err_cap, "lo_hz out of range (2070-2750 or 4640-8000 MHz)");
			return -1;
		}
		if (have_band && band == 0 && lo_hz > 2750000000ll) {
			snprintf(err, err_cap, "band 0 lo_hz must be in 2070-2750 MHz");
			return -1;
		}
		if (have_band && band > 0 && lo_hz < 4640000000ll) {
			snprintf(err, err_cap, "band %lld lo_hz must be in 4640-8000 MHz", (long long)band);
			return -1;
		}
	}
	if (have_piece && piece != 0 && (piece < 256 || piece > 8192)) {
		snprintf(err, err_cap, "piece must be 0 or 256..8192");
		return -1;
	}
	if (have_link && link_mbps != 0 && (link_mbps < 10 || link_mbps > 100000)) {
		snprintf(err, err_cap, "link_mbps must be 0 or 10..100000");
		return -1;
	}
	if (have_iface && iface[0] != '\0' &&
	    (strlen(iface) > 15 || !isalnum((unsigned char)iface[0]) ||
	     strcmp(iface, "lo") == 0 || strstr(iface, "..") != NULL || !valid_iface_name(iface))) {
		snprintf(err, err_cap, "iface must be a valid interface name (1..15 chars)");
		return -1;
	}
	if (have_pack && strcmp(packing, "auto") && strcmp(packing, "raw") && strcmp(packing, "half") &&
	    strcmp(packing, "full") && strcmp(packing, "split") && strcmp(packing, "16") &&
	    strcmp(packing, "14") && strcmp(packing, "8") && strcmp(packing, "7")) {
		snprintf(err, err_cap, "invalid packing");
		return -1;
	}
	if (have_pack && have_rate) {
		int is_red = !strcmp(packing, "16") || !strcmp(packing, "14") ||
			     !strcmp(packing, "8") || !strcmp(packing, "7");
		if ((!strcmp(packing, "full") || is_red) && rate > 160) {
			snprintf(err, err_cap, "packing %s supports up to 160 Msps", packing);
			return -1;
		}
		if (!strcmp(packing, "split") && rate <= 160) {
			snprintf(err, err_cap, "packing split requires 320 Msps");
			return -1;
		}
	}
	if (have_pack && !strcmp(packing, "split") && have_piece && piece > 0) {
		snprintf(err, err_cap, "packing split requires whole slices (piece=0)");
		return -1;
	}
	if (have_dst) {
		struct in_addr a;

		if (inet_pton(AF_INET, dst_ip, &a) != 1) {
			snprintf(err, err_cap, "dst_ip must be a valid IPv4 address");
			return -1;
		}
	}

	/* Preserve validated overrides saved via /api/config/sdr when not supplied inline.
	 * Note: SDR_LINK_MBPS is intentionally NOT carried forward when omitted so blanking the
	 * Hub card's Link Cap field reverts to /etc/w1700k/sdr.conf without clobbering it. */
	char prev_gain[32] = "", prev_iface[32] = "", prev_piece[32] = "";
	const struct cfg_svc_spec *sdr_spec = cfg_find_service("sdr");

	if (sdr_spec) {
		struct cfg_kv prev[16];
		int nprev = cfg_read_file(sdr_spec, path, prev, 16);

		for (int i = 0; i < nprev; i++) {
			if (!prev[i].val[0])
				continue;
			if (strcmp(prev[i].key, "SDR_GAIN") == 0)
				snprintf(prev_gain, sizeof(prev_gain), "%.*s",
					 (int)(sizeof(prev_gain) - 1), prev[i].val);
			else if (strcmp(prev[i].key, "SDR_IFACE") == 0)
				snprintf(prev_iface, sizeof(prev_iface), "%.*s",
					 (int)(sizeof(prev_iface) - 1), prev[i].val);
			else if (strcmp(prev[i].key, "SDR_PIECE") == 0)
				snprintf(prev_piece, sizeof(prev_piece), "%.*s",
					 (int)(sizeof(prev_piece) - 1), prev[i].val);
		}
	}

	mkdir(run_dir, 0755);
	char buf[768];
	struct sb sb;
	sb_init(&sb, buf, sizeof(buf));
	sb_puts(&sb, "# Generated by w1700k-hubd from validated API options\n");
	if (have_band)
		sb_printf(&sb, "SDR_BAND=%lld\n", (long long)band);
	if (have_rate)
		sb_printf(&sb, "SDR_RATE=%lld\n", (long long)rate);
	if (have_lo)
		sb_printf(&sb, "SDR_LO=%lld\n", (long long)lo_hz);
	else if (have_band)
		sb_puts(&sb, "SDR_LO=\n");
	if (have_pack)
		sb_printf(&sb, "SDR_PACKING=%s\n", packing);
	if (have_dst)
		sb_printf(&sb, "SDR_DST_IP=%s\n", dst_ip);
	if (have_iface) {
		if (iface[0])
			sb_printf(&sb, "SDR_IFACE=%s\n", iface);
		else
			sb_puts(&sb, "SDR_IFACE=\n");
	} else if (prev_iface[0]) {
		sb_printf(&sb, "SDR_IFACE=%s\n", prev_iface);
	}
	if (have_link) {
		if (link_mbps == 0)
			sb_puts(&sb, "SDR_LINK_MBPS=\n");
		else
			sb_printf(&sb, "SDR_LINK_MBPS=%lld\n", (long long)link_mbps);
	}
	if (have_piece) {
		if (piece == 0)
			sb_puts(&sb, "SDR_PIECE=\n");
		else
			sb_printf(&sb, "SDR_PIECE=%lld\n", (long long)piece);
	} else if (prev_piece[0]) {
		sb_printf(&sb, "SDR_PIECE=%s\n", prev_piece);
	}
	if (prev_gain[0])
		sb_printf(&sb, "SDR_GAIN=%s\n", prev_gain);
	if (write_file_atomic(path, sb.buf) != 0) {
		snprintf(err, err_cap, "cannot write override.conf");
		return -1;
	}
	return 0;
}

/* Validate and write TX runtime override.conf (in /run/w1700k-tx/ tmpfs — zero reboot,
 * automatically reverts to safe loopback default on reboot). */
static int write_tx_override(const char *run_dir, const char *body, char *err, size_t err_cap,
			     char *out_mode, size_t mode_cap, int *out_have_mode,
			     int *out_band, int *out_have_band)
{
	char mode[32] = "";
	int64_t band = 0;
	int have_mode = json_get_str(body, "mode", mode, sizeof(mode));
	int have_band = json_get_i64(body, "band", &band);
	char path[PATH_MAX];

	*out_have_mode = have_mode;
	*out_have_band = have_band;
	if (snprintf(path, sizeof(path), "%s/override.conf", run_dir) >= (int)sizeof(path))
		return -1;
	if (!have_mode && !have_band)
		return 0;

	if (have_mode && strcmp(mode, "loopback") != 0 && strcmp(mode, "digital") != 0 &&
	    strcmp(mode, "antenna") != 0) {
		snprintf(err, err_cap, "mode must be loopback, digital, or antenna");
		return -1;
	}
	if (have_band && (band < 0 || band > 2)) {
		snprintf(err, err_cap, "band must be 0, 1, or 2");
		return -1;
	}

	/* Preserve any existing unspecified field in override.conf */
	const char *cur_mode = "loopback";
	int cur_band = 0;
	FILE *rf = fopen(path, "r");

	if (rf) {
		char line[128];

		while (fgets(line, sizeof(line), rf)) {
			if (strncmp(line, "TX_MODE=", 8) == 0) {
				char *v = line + 8;
				size_t n = strcspn(v, "\r\n \t");

				if (n == 8 && strncmp(v, "loopback", 8) == 0)
					cur_mode = "loopback";
				else if (n == 7 && strncmp(v, "digital", 7) == 0)
					cur_mode = "digital";
				else if (n == 7 && strncmp(v, "antenna", 7) == 0)
					cur_mode = "antenna";
			} else if (strncmp(line, "TX_BAND=", 8) == 0) {
				int b = atoi(line + 8);

				if (b >= 0 && b <= 2)
					cur_band = b;
			}
		}
		fclose(rf);
	}
	if (have_mode) {
		if (strcmp(mode, "digital") == 0)
			cur_mode = "digital";
		else if (strcmp(mode, "antenna") == 0)
			cur_mode = "antenna";
		else
			cur_mode = "loopback";
	}
	if (have_band)
		cur_band = (int)band;

	mkdir(run_dir, 0755);
	char buf[256];
	struct sb sb;

	sb_init(&sb, buf, sizeof(buf));
	sb_puts(&sb, "# Generated by w1700k-hubd from validated TX options (tmpfs, no reboot)\n");
	sb_printf(&sb, "TX_MODE=%s\nTX_BAND=%d\n", cur_mode, cur_band);
	if (write_file_atomic(path, sb.buf) != 0) {
		snprintf(err, err_cap, "cannot write override.conf");
		return -1;
	}
	if (out_mode && mode_cap > 0)
		snprintf(out_mode, mode_cap, "%s", cur_mode);
	if (out_band)
		*out_band = cur_band;
	return 0;
}

/* Push live JSON {"cmd":"config",...} to a running w1700k-txd on 127.0.0.1:<ctl_port>.
 * Returns 0 on {"ok":true}, -1 if unreachable or rejected. */
static int tx_ctl_send_live(int ctl_port, const char *mode, int band, char *resp, size_t rcap)
{
	if (ctl_port <= 0 || ctl_port > 65535)
		return -1;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)ctl_port);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	int r = connect(fd, (const struct sockaddr *)&sa, sizeof(sa));

	if (r < 0 && errno == EINPROGRESS) {
		struct pollfd pfd = { .fd = fd, .events = POLLOUT };

		r = poll(&pfd, 1, 1000);
		if (r > 0) {
			int so_err = 0;
			socklen_t slen = sizeof(so_err);

			if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0)
				r = -1;
			else
				r = 0;
		} else {
			r = -1;
		}
	}
	if (r != 0) {
		close(fd);
		return -1;
	}

	char msg[160];
	int mlen = snprintf(msg, sizeof(msg), "{\"cmd\":\"config\",\"mode\":\"%s\",\"band\":%d}\n", mode, band);

	if (mlen <= 0 || (size_t)mlen >= sizeof(msg)) {
		close(fd);
		return -1;
	}
	size_t sent = 0;

	while (sent < (size_t)mlen) {
		struct pollfd pfd = { .fd = fd, .events = POLLOUT };

		if (poll(&pfd, 1, 1000) <= 0) {
			close(fd);
			return -1;
		}
		ssize_t n = send(fd, msg + sent, (size_t)mlen - sent, MSG_NOSIGNAL);

		if (n <= 0) {
			if (n < 0 && errno == EINTR)
				continue;
			close(fd);
			return -1;
		}
		sent += (size_t)n;
	}

	size_t got = 0;

	if (resp && rcap > 0)
		resp[0] = '\0';
	while (got + 1 < rcap) {
		struct pollfd pfd = { .fd = fd, .events = POLLIN };

		if (poll(&pfd, 1, 1500) <= 0)
			break;
		ssize_t n = recv(fd, resp + got, rcap - 1 - got, 0);

		if (n <= 0) {
			if (n < 0 && errno == EINTR)
				continue;
			break;
		}
		got += (size_t)n;
		resp[got] = '\0';
		if (strchr(resp, '\n'))
			break;
	}
	close(fd);
	return (resp && strstr(resp, "\"ok\":true")) ? 0 : -1;
}

/* ---- HTTP/1.1 server ------------------------------------------------------------------------- */

static void listen_on(struct hub_server *h)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), one = 1;

	if (fd < 0)
		return;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(fd, (const struct sockaddr *)&h->addr, sizeof(h->addr)) || listen(fd, 16)) {
		close(fd);
		return;
	}
	struct sockaddr_in bound;
	socklen_t blen = sizeof(bound);

	if (getsockname(fd, (struct sockaddr *)&bound, &blen) == 0)
		h->bound_port = (int)ntohs(bound.sin_port);
	h->listener = fd;
	write_hub_status(h);
	if (h->cfg.port_file) {
		char pbuf[32];

		snprintf(pbuf, sizeof(pbuf), "%d\n", h->bound_port);
		write_file_atomic(h->cfg.port_file, pbuf);
	}
}

/* Parse Content-Length strictly: reject duplicates and Transfer-Encoding: chunked. */
static int parse_headers(const char *req, const char *hdr_end, size_t *out_len)
{
	*out_len = 0;
	int seen_cl = 0;
	const char *line = strstr(req, "\r\n");

	while (line && line < hdr_end) {
		line += 2;
		if (line >= hdr_end)
			break;
		const char *eol = strstr(line, "\r\n");

		if (!eol || eol > hdr_end)
			eol = hdr_end;
		size_t llen = (size_t)(eol - line);

		if (llen >= 18 && strncasecmp(line, "Transfer-Encoding:", 18) == 0)
			return -2;	/* chunked / transfer-encoding not supported */
		if (llen >= 15 && strncasecmp(line, "Content-Length:", 15) == 0) {
			if (seen_cl)
				return -1;	/* duplicate Content-Length */
			const char *v = line + 15;

			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v >= eol || !isdigit((unsigned char)*v))
				return -1;
			size_t val = 0;

			while (v < eol && isdigit((unsigned char)*v)) {
				if (val <= REQ_BUF_MAX)
					val = val * 10u + (size_t)(*v - '0');
				v++;
			}
			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v != eol)
				return -1;
			*out_len = val;
			seen_cl = 1;
		}
		line = eol;
	}
	return 0;
}

static void handle_ota_confirm(struct hub_server *h, int cidx)
{
	struct http_client *c = &h->clients[cidx];

	if (h->job.active) {
		const char *err = "{\"ok\":false,\"error\":\"another control action is already in progress\"}\n";

		set_response(c, 409, "Conflict", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (!h->cfg.ota_script || access(h->cfg.ota_script, X_OK) != 0) {
		const char *err = "{\"ok\":false,\"error\":\"system-update is not available\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (h->ota_probe.active) {
		const char *err = "{\"ok\":false,\"error\":\"OTA status check is in progress, retry shortly\"}\n";

		set_response(c, 409, "Conflict", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (!h->health.ota_pending) {
		const char *err = "{\"ok\":false,\"error\":\"no unconfirmed OTA update is pending\"}\n";

		set_response(c, 409, "Conflict", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	memset(&h->job, 0, sizeof(h->job));
	h->job.active = 1;
	h->job.client_idx = cidx;
	h->job.is_ota = 1;
	h->job.cmd = "confirm";
	h->job.pid = -1;
	h->job.pipe_fd = -1;
	c->mode = CLI_WAIT_ACTION;
	c->mode_start_ms = now_ms();
	job_spawn_step(h);
}

static void handle_action(struct hub_server *h, int cidx, const char *body)
{
	struct http_client *c = &h->clients[cidx];
	char svc[32] = "", action[32] = "";

	if (h->job.active) {
		const char *err = "{\"ok\":false,\"error\":\"another control action is already in progress\"}\n";

		set_response(c, 409, "Conflict", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (!json_get_str(body, "service", svc, sizeof(svc)) ||
	    !json_get_str(body, "action", action, sizeof(action))) {
		const char *err = "{\"ok\":false,\"error\":\"expected JSON with service and action\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (strcmp(svc, "ota") == 0) {
		if (strcmp(action, "confirm") != 0) {
			const char *err = "{\"ok\":false,\"error\":\"only action=confirm is valid for service=ota\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		handle_ota_confirm(h, cidx);
		return;
	}
	if (strcmp(svc, "gps") == 0) {
		int is_on = (strcmp(action, "on") == 0);
		int is_off = (strcmp(action, "off") == 0);
		int keep = 0;

		if (!is_on && !is_off) {
			const char *err = "{\"ok\":false,\"error\":\"action must be on or off for service=gps\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		json_get_bool(body, "keep", &keep);
		memset(&h->job, 0, sizeof(h->job));
		h->job.active = 1;
		h->job.client_idx = cidx;
		h->job.is_gps = 1;
		h->job.cmd = is_on ? "on" : "off";
		h->job.arg2 = keep ? "--keep" : NULL;
		h->job.pid = -1;
		h->job.pipe_fd = -1;
		c->mode = CLI_WAIT_ACTION;
		c->mode_start_ms = now_ms();
		job_spawn_step(h);
		return;
	}
	if (strcmp(svc, "efr32") == 0) {
		int is_on = (strcmp(action, "on") == 0);
		int is_off = (strcmp(action, "off") == 0);
		int keep = 0;

		if (!is_on && !is_off) {
			const char *err = "{\"ok\":false,\"error\":\"action must be on or off for service=efr32\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		json_get_bool(body, "keep", &keep);
		memset(&h->job, 0, sizeof(h->job));
		h->job.active = 1;
		h->job.client_idx = cidx;
		h->job.is_efr32 = 1;
		h->job.cmd = is_on ? "on" : "off";
		h->job.arg2 = keep ? "--keep" : NULL;
		h->job.pid = -1;
		h->job.pipe_fd = -1;
		c->mode = CLI_WAIT_ACTION;
		c->mode_start_ms = now_ms();
		job_spawn_step(h);
		return;
	}

	int is_start = (strcmp(action, "start") == 0);
	int is_stop = (strcmp(action, "stop") == 0);
	int is_config = (strcmp(action, "config") == 0);

	if (!is_start && !is_stop && !(is_config && strcmp(svc, "tx") == 0)) {
		const char *err = "{\"ok\":false,\"error\":\"action must be start or stop\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	if (strcmp(svc, "all") == 0) {
		if (!is_stop) {
			const char *err = "{\"ok\":false,\"error\":\"only action=stop is valid for service=all\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		memset(&h->job, 0, sizeof(h->job));
		h->job.active = 1;
		h->job.client_idx = cidx;
		h->job.is_all = 1;
		h->job.svc_idx = 0;
		h->job.cmd = "stop";
		h->job.pid = -1;
		h->job.pipe_fd = -1;
		c->mode = CLI_WAIT_ACTION;
		c->mode_start_ms = now_ms();
		job_spawn_step(h);
		return;
	}

	int idx = -1;

	for (int i = 0; i < NUM_SERVICES; i++) {
		if (strcmp(svc, h->cfg.svcs[i].id) == 0) {
			idx = i;
			break;
		}
	}
	if (idx < 0) {
		const char *err = "{\"ok\":false,\"error\":\"unknown service (expected sniffer, sigwatch, gpsview, spectrum, radar, elrs, esb, esb-video, droneid, sdr, tx, or all)\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (idx == SVC_TX && (!h->cfg.svcs[SVC_TX].script || access(h->cfg.svcs[SVC_TX].script, X_OK) != 0)) {
		const char *err = "{\"ok\":false,\"error\":\"tx service is not installed (build with --with-tx)\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	int has_overrides_obj = (json_find_val(body, "overrides") != NULL);

	if (has_overrides_obj && is_start) {
		if (idx == SVC_TX) {
			const char *err = "{\"ok\":false,\"error\":\"overrides object is not permitted for tx\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		const struct cfg_svc_spec *spec = cfg_find_service(h->cfg.svcs[idx].id);
		struct cfg_kv kvs[16];
		char oerr[160] = "";
		int nkvs = spec ? cfg_parse_object_json(body, "overrides", kvs, 16, oerr, sizeof(oerr)) : -1;

		if (!spec || nkvs < 0 ||
		    cfg_merge_and_write_override(spec, h->cfg.svcs[idx].run_dir, kvs, (size_t)nkvs,
						 NULL, oerr, sizeof(oerr)) != 0) {
			char resp[256];
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_puts(&sb, "{\"ok\":false,\"error\":");
			sb_put_json_str(&sb, oerr[0] ? oerr : "invalid service overrides");
			sb_puts(&sb, "}\n");
			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
			return;
		}
	} else if (idx == SVC_SDR && is_start) {
		char oerr[128] = "";

		if (write_sdr_override(h->cfg.svcs[SVC_SDR].run_dir, body, oerr, sizeof(oerr)) != 0) {
			char resp[256];
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_puts(&sb, "{\"ok\":false,\"error\":");
			sb_put_json_str(&sb, oerr[0] ? oerr : "invalid SDR options");
			sb_puts(&sb, "}\n");
			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
			return;
		}
	}

	if (idx == SVC_TX && (is_start || is_config)) {
		char oerr[128] = "", tx_mode[32] = "loopback";
		int tx_band = 0, have_mode = 0, have_band = 0;

		if (write_tx_override(h->cfg.svcs[SVC_TX].run_dir, body, oerr, sizeof(oerr),
				      tx_mode, sizeof(tx_mode), &have_mode, &tx_band, &have_band) != 0) {
			char resp[256];
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_puts(&sb, "{\"ok\":false,\"error\":");
			sb_put_json_str(&sb, oerr[0] ? oerr : "invalid TX options");
			sb_puts(&sb, "}\n");
			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
			return;
		}
		if (is_config) {
			if (!have_mode && !have_band) {
				const char *err = "{\"ok\":false,\"error\":\"tx config requires mode and/or band\"}\n";

				set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
				return;
			}
			char ctl_resp[256] = "";
			int live = (tx_ctl_send_live(h->cfg.svcs[SVC_TX].spa_port, tx_mode, tx_band,
						     ctl_resp, sizeof(ctl_resp)) == 0);
			char resp[320];
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_puts(&sb, "{\"ok\":true,\"service\":\"tx\",\"action\":\"config\",\"live\":");
			sb_puts(&sb, live ? "true" : "false");
			sb_puts(&sb, ",\"mode\":");
			sb_put_json_str(&sb, tx_mode);
			sb_printf(&sb, ",\"band\":%d}\n", tx_band);
			set_response(c, 200, "OK", "application/json", (const uint8_t *)sb.buf, sb.len);
			return;
		}
	}

	if (is_start && is_radio_service_idx(idx)) {
		thermal_abort_reset(&h->thermal);
		h->thermal.radio_eco_sleep = 0;
		h->thermal.idle_since_ms = 0u;
		h->thermal.radio_loaded = 1;
	}
	memset(&h->job, 0, sizeof(h->job));
	h->job.active = 1;
	h->job.client_idx = cidx;
	h->job.is_all = 0;
	h->job.svc_idx = idx;
	h->job.cmd = is_start ? "start" : "stop";
	h->job.pid = -1;
	h->job.pipe_fd = -1;
	c->mode = CLI_WAIT_ACTION;
	c->mode_start_ms = now_ms();
	job_spawn_step(h);
}

/* ---- Spectrum-to-Service Click-to-Demodulate Handoff (POST /api/handoff) --------------------- */

static int handoff_band_from_freq(double freq_mhz, int *out_band_idx, const char **out_band_str)
{
	if (freq_mhz >= 2080.0 && freq_mhz <= 2750.0) {
		*out_band_idx = 0;
		*out_band_str = "2g4";
		return 0;
	}
	if (freq_mhz >= 4650.0 && freq_mhz < 5925.0) {
		*out_band_idx = 1;
		*out_band_str = "5g";
		return 0;
	}
	if (freq_mhz >= 5925.0 && freq_mhz <= 7580.0) {
		*out_band_idx = 2;
		*out_band_str = "6g";
		return 0;
	}
	return -1;
}

static int handoff_parse_band(const char *s, int *out_band_idx, const char **out_band_str)
{
	if (!s || !*s)
		return -1;
	if (!strcmp(s, "2g4") || !strcmp(s, "0")) {
		*out_band_idx = 0;
		*out_band_str = "2g4";
		return 0;
	}
	if (!strcmp(s, "5g") || !strcmp(s, "1")) {
		*out_band_idx = 1;
		*out_band_str = "5g";
		return 0;
	}
	if (!strcmp(s, "6g") || !strcmp(s, "2")) {
		*out_band_idx = 2;
		*out_band_str = "6g";
		return 0;
	}
	return -1;
}

static void handoff_upsert_kv(struct cfg_kv *kvs, size_t *nkvs, size_t cap,
			      const char *key, const char *val)
{
	for (size_t i = 0; i < *nkvs; i++) {
		if (strcmp(kvs[i].key, key) == 0) {
			snprintf(kvs[i].val, sizeof(kvs[i].val), "%.*s",
				 (int)(sizeof(kvs[i].val) - 1), val);
			return;
		}
	}
	if (*nkvs < cap) {
		snprintf(kvs[*nkvs].key, sizeof(kvs[*nkvs].key), "%.*s",
			 (int)(sizeof(kvs[*nkvs].key) - 1), key);
		snprintf(kvs[*nkvs].val, sizeof(kvs[*nkvs].val), "%.*s",
			 (int)(sizeof(kvs[*nkvs].val) - 1), val);
		(*nkvs)++;
	}
}

static void handle_handoff(struct hub_server *h, int cidx, const char *body)
{
	struct http_client *c = &h->clients[cidx];
	char svc[32] = "", band_in[16] = "";

	if (h->job.active) {
		const char *err = "{\"ok\":false,\"error\":\"another control action is already in progress\"}\n";

		set_response(c, 409, "Conflict", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (!json_get_str(body, "service", svc, sizeof(svc)) || !svc[0]) {
		const char *err = "{\"ok\":false,\"error\":\"expected JSON with service\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (strcmp(svc, "tx") == 0) {
		const char *err = "{\"ok\":false,\"error\":\"tx handoff is not permitted\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	int idx = -1;

	for (int i = 0; i < NUM_SERVICES; i++) {
		if (strcmp(svc, h->cfg.svcs[i].id) == 0) {
			idx = i;
			break;
		}
	}
	if (idx < 0 || idx == SVC_TX || idx == SVC_GPSVIEW) {
		const char *err = "{\"ok\":false,\"error\":\"unsupported handoff service\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	const struct cfg_svc_spec *spec = cfg_find_service(h->cfg.svcs[idx].id);

	if (!spec) {
		const char *err = "{\"ok\":false,\"error\":\"service has no validated config schema\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	int have_freq = 0, band_idx = -1;
	double freq_mhz = 0.0;
	const char *band_str = "";

	if (json_find_val(body, "freq_mhz") != NULL) {
		if (!json_get_double(body, "freq_mhz", &freq_mhz) ||
		    handoff_band_from_freq(freq_mhz, &band_idx, &band_str) != 0) {
			const char *err = "{\"ok\":false,\"error\":\"freq_mhz out of supported MT7996 ranges (2080-2750, 4650-5925, 5925-7580 MHz)\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		have_freq = 1;
	}
	if (json_find_val(body, "band") != NULL) {
		int req_bidx = -1;
		const char *req_bstr = "";

		if (!json_get_str(body, "band", band_in, sizeof(band_in)) ||
		    handoff_parse_band(band_in, &req_bidx, &req_bstr) != 0) {
			const char *err = "{\"ok\":false,\"error\":\"band must be 2g4, 5g, or 6g\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		if (have_freq && req_bidx != band_idx) {
			const char *err = "{\"ok\":false,\"error\":\"band does not match freq_mhz\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		band_idx = req_bidx;
		band_str = req_bstr;
	}

	/* Enforce service RF band compatibility before writing any overrides. */
	if (band_idx >= 0) {
		if ((idx == SVC_ELRS || idx == SVC_ESB || idx == SVC_ESB_VIDEO) && band_idx != 0) {
			const char *err = "{\"ok\":false,\"error\":\"service only supports 2.4 GHz band\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		if (idx == SVC_DRONEID && band_idx == 2) {
			const char *err = "{\"ok\":false,\"error\":\"droneid supports 2.4 GHz and 5.8 GHz bands only\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
	}

	/* Derive safe frequency/band defaults (preserving ESB_FILTER=320 unless explicitly overridden). */
	struct cfg_kv kvs[16];
	size_t nkvs = 0;
	char vbuf[32];

	if (idx == SVC_ESB && have_freq) {
		if (freq_mhz > 2484.0 && freq_mhz <= 2525.0)
			handoff_upsert_kv(kvs, &nkvs, 16, "ESB_BAND_MODE", "oob");
		else
			handoff_upsert_kv(kvs, &nkvs, 16, "ESB_BAND_MODE", "wide");
	} else if (idx == SVC_DRONEID && band_idx >= 0) {
		snprintf(vbuf, sizeof(vbuf), "%d", band_idx == 1 ? 1 : 0);
		handoff_upsert_kv(kvs, &nkvs, 16, "DRONEID_BAND", vbuf);
	} else if (idx == SVC_RADAR && band_idx >= 0) {
		handoff_upsert_kv(kvs, &nkvs, 16, "RADAR_BAND", band_str);
		if (have_freq) {
			int ch = 36;

			if (band_idx == 0) {
				if (freq_mhz >= 2479.0) {
					ch = 14;
				} else {
					ch = (int)((freq_mhz - 2407.0) / 5.0 + 0.5);
					if (ch < 1) ch = 1;
					if (ch > 13) ch = 13;
				}
			} else if (band_idx == 1) {
				ch = (int)((freq_mhz - 5000.0) / 5.0 + 0.5);
				if (ch < 36) ch = 36;
				if (ch > 177) ch = 177;
			} else {
				ch = (int)((freq_mhz - 5950.0) / 5.0 + 0.5);
				if (ch < 1) ch = 1;
				if (ch > 233) ch = 233;
			}
			snprintf(vbuf, sizeof(vbuf), "%d", ch);
			handoff_upsert_kv(kvs, &nkvs, 16, "RADAR_CHANNEL", vbuf);
		}
	} else if (idx == SVC_SDR && band_idx >= 0) {
		snprintf(vbuf, sizeof(vbuf), "%d", band_idx);
		handoff_upsert_kv(kvs, &nkvs, 16, "SDR_BAND", vbuf);
		if (have_freq) {
			int64_t lo_hz = (int64_t)(freq_mhz * 1000000.0 + 0.5);

			snprintf(vbuf, sizeof(vbuf), "%lld", (long long)lo_hz);
			handoff_upsert_kv(kvs, &nkvs, 16, "SDR_LO", vbuf);
		}
	} else if (idx == SVC_SNIFFER && band_idx >= 0) {
		if (band_idx == 1 || band_idx == 2)
			handoff_upsert_kv(kvs, &nkvs, 16, "SNIFFER_TRIBAND", "1");
		else if (have_freq && freq_mhz >= 2479.0)
			handoff_upsert_kv(kvs, &nkvs, 16, "SNIFFER_CHANNELS", "1-14");
	}

	/* Parse and overlay any explicit validated caller overrides. */
	struct cfg_kv explicit_kvs[16];
	char oerr[160] = "";
	int nexp = cfg_parse_object_json(body, "overrides", explicit_kvs, 16, oerr, sizeof(oerr));

	if (nexp == -1) {
		char resp[256];
		struct sb sb;

		sb_init(&sb, resp, sizeof(resp));
		sb_puts(&sb, "{\"ok\":false,\"error\":");
		sb_put_json_str(&sb, oerr[0] ? oerr : "invalid overrides object");
		sb_puts(&sb, "}\n");
		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
		return;
	}
	if (nexp > 0) {
		for (int i = 0; i < nexp; i++) {
			if (cfg_validate_kv(spec->svc_id, explicit_kvs[i].key, explicit_kvs[i].val,
					    oerr, sizeof(oerr)) != 0) {
				char resp[256];
				struct sb sb;

				sb_init(&sb, resp, sizeof(resp));
				sb_puts(&sb, "{\"ok\":false,\"error\":");
				sb_put_json_str(&sb, oerr[0] ? oerr : "invalid override values");
				sb_puts(&sb, "}\n");
				set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
				return;
			}
		}
		for (int i = 0; i < nexp; i++)
			handoff_upsert_kv(kvs, &nkvs, 16, explicit_kvs[i].key, explicit_kvs[i].val);
	}

	if (!h->cfg.svcs[idx].script || access(h->cfg.svcs[idx].script, X_OK) != 0) {
		const char *err = "{\"ok\":false,\"error\":\"target service script is not installed\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	int written = 0;

	if (nkvs > 0 &&
	    cfg_merge_and_write_override(spec, h->cfg.svcs[idx].run_dir, kvs, nkvs,
					 &written, oerr, sizeof(oerr)) != 0) {
		char resp[256];
		struct sb sb;

		sb_init(&sb, resp, sizeof(resp));
		sb_puts(&sb, "{\"ok\":false,\"error\":");
		sb_put_json_str(&sb, oerr[0] ? oerr : "invalid override values");
		sb_puts(&sb, "}\n");
		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
		return;
	}

	if (is_radio_service_idx(idx)) {
		thermal_abort_reset(&h->thermal);
		h->thermal.radio_eco_sleep = 0;
		h->thermal.idle_since_ms = 0u;
		h->thermal.radio_loaded = 1;
	}
	memset(&h->job, 0, sizeof(h->job));
	h->job.active = 1;
	h->job.client_idx = cidx;
	h->job.is_handoff = 1;
	h->job.handoff_have_freq = have_freq;
	h->job.handoff_freq_mhz = freq_mhz;
	snprintf(h->job.handoff_band, sizeof(h->job.handoff_band), "%s", band_str);
	h->job.handoff_overrides_written = written;
	h->job.handoff_spa_port = h->cfg.svcs[idx].spa_port;
	if (h->cfg.svcs[idx].spa_port > 0)
		snprintf(h->job.handoff_redirect, sizeof(h->job.handoff_redirect), "/svc/%s/", h->cfg.svcs[idx].id);
	else
		snprintf(h->job.handoff_redirect, sizeof(h->job.handoff_redirect), "/");
	h->job.svc_idx = idx;
	h->job.cmd = "start";
	h->job.pid = -1;
	h->job.pipe_fd = -1;
	c->mode = CLI_WAIT_ACTION;
	c->mode_start_ms = now_ms();
	job_spawn_step(h);
}

static void handle_thermal(struct hub_server *h, int cidx, const char *body)
{
	struct http_client *c = &h->clients[cidx];
	int have_prof = 0, have_idle = 0, new_idle = 0;
	enum fan_profile new_prof = h->thermal.profile;
	char err[128] = "";

	if (thermal_parse_request_json(body, &have_prof, &new_prof, &have_idle, &new_idle,
				       err, sizeof(err)) != 0) {
		char resp[256];
		struct sb sb;

		sb_init(&sb, resp, sizeof(resp));
		sb_puts(&sb, "{\"ok\":false,\"error\":");
		sb_put_json_str(&sb, err[0] ? err : "invalid thermal request");
		sb_puts(&sb, "}\n");
		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
		return;
	}

	enum fan_profile p = have_prof ? new_prof : h->thermal.profile;
	int idle = have_idle ? new_idle : h->thermal.idle_sleep_s;

	if (thermal_write_run_conf(h->cfg.thermal_run_conf, p, idle) != 0) {
		const char *werr = "{\"ok\":false,\"error\":\"failed to write thermal runtime config\"}\n";

		set_response(c, 500, "Internal Server Error", "application/json",
			     (const uint8_t *)werr, strlen(werr));
		return;
	}

	thermal_set_config(&h->thermal, h->cfg.health.hwmon_dir, p, idle,
			   h->health.have_temp, h->health.temp_c);
	led_emit_hub_hint(h);
	if (have_idle) {
		if (idle == 0)
			h->thermal.idle_since_ms = 0u;
		else
			thermal_eco_tick(&h->thermal, any_radio_service_active(h), h->job.active,
					 h->cfg.state_file, h->cfg.reset_bin, h->cfg.radio_dev, now_ms());
	}

	char resp[256];
	struct sb sb;

	sb_init(&sb, resp, sizeof(resp));
	sb_printf(&sb, "{\"ok\":true,\"fan_profile\":\"%s\",\"pwm_pct\":%d,"
		  "\"thermal_failsafe\":%s,\"idle_sleep_s\":%d,\"radio_eco_sleep\":%s}\n",
		  thermal_profile_name(h->thermal.profile),
		  h->thermal.pwm_pct,
		  h->thermal.thermal_failsafe ? "true" : "false",
		  h->thermal.idle_sleep_s,
		  h->thermal.radio_eco_sleep ? "true" : "false");
	set_response(c, 200, "OK", "application/json", (const uint8_t *)sb.buf, sb.len);
}

static int parse_led_mode_json(const char *body, int *out_mode)
{
	if (!body || !out_mode)
		return -1;
	const char *p = body;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return -1;
	p++;
	int got_mode = 0;

	while (*p && isspace((unsigned char)*p))
		p++;
	while (*p && *p != '}') {
		if (*p != '"')
			return -1;
		p++;
		const char *ks = p;

		while (*p && *p != '"') {
			if (*p == '\\')
				return -1;
			p++;
		}
		if (*p != '"')
			return -1;
		size_t klen = (size_t)(p - ks);

		p++;
		while (*p && isspace((unsigned char)*p))
			p++;
		if (*p != ':')
			return -1;
		p++;
		while (*p && isspace((unsigned char)*p))
			p++;
		if (klen != 4 || memcmp(ks, "mode", 4) != 0)
			return -1;
		if (*p != '"')
			return -1;
		p++;
		char val[24];
		size_t vlen = 0;

		while (*p && *p != '"') {
			if (*p == '\\' || vlen + 1 >= sizeof(val))
				return -1;
			val[vlen++] = *p++;
		}
		if (*p != '"')
			return -1;
		val[vlen] = '\0';
		p++;
		if (!led_parse_mode_word(val, out_mode))
			return -1;
		got_mode = 1;
		while (*p && isspace((unsigned char)*p))
			p++;
		if (*p == ',') {
			p++;
			while (*p && isspace((unsigned char)*p))
				p++;
			if (*p == '}')
				return -1;
		} else if (*p != '}') {
			return -1;
		}
	}
	if (*p != '}' || !got_mode)
		return -1;
	p++;
	while (*p && isspace((unsigned char)*p))
		p++;
	return *p == '\0' ? 0 : -1;
}

static void handle_led(struct hub_server *h, int cidx, const char *method, const char *body)
{
	struct http_client *c = &h->clients[cidx];

	if (!strcmp(method, "GET")) {
		led_load_mode(h);
		char resp[128];
		int n = snprintf(resp, sizeof(resp),
				 "{\"ok\":true,\"mode\":\"%s\",\"modes\":[\"sdr\",\"tactical\"]}\n",
				 led_mode_str(h->led_mode));

		set_response(c, 200, "OK", "application/json", (const uint8_t *)resp, n > 0 ? (size_t)n : 0);
		return;
	}
	if (!strcmp(method, "POST")) {
		int mode = 0;

		if (parse_led_mode_json(body, &mode) != 0) {
			const char *err = "{\"ok\":false,\"error\":\"mode must be sdr or tactical\"}\n";

			set_response(c, 400, "Bad Request", "application/json",
				     (const uint8_t *)err, strlen(err));
			return;
		}
		if (led_write_run_mode(h->cfg.led_run_mode, mode) != 0) {
			const char *err = "{\"ok\":false,\"error\":\"failed to write runtime led mode\"}\n";

			set_response(c, 500, "Internal Server Error", "application/json",
				     (const uint8_t *)err, strlen(err));
			return;
		}
		h->led_mode = mode;
		char resp[128];
		int n = snprintf(resp, sizeof(resp),
				 "{\"ok\":true,\"mode\":\"%s\",\"modes\":[\"sdr\",\"tactical\"]}\n",
				 led_mode_str(h->led_mode));

		set_response(c, 200, "OK", "application/json", (const uint8_t *)resp, n > 0 ? (size_t)n : 0);
		return;
	}
	const char *ma = "{\"ok\":false,\"error\":\"method not allowed\"}\n";

	set_response(c, 405, "Method Not Allowed", "application/json", (const uint8_t *)ma, strlen(ma));
}

static int parse_identify_json(const char *body, int *out_stop, int *out_duration_s)
{
	if (!out_stop || !out_duration_s)
		return -1;
	*out_stop = 0;
	*out_duration_s = IDENTIFY_DEFAULT_S;
	if (!body)
		return 0;
	const char *p = body;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p == '\0')
		return 0;
	if (*p != '{')
		return -1;
	p++;
	int got_stop = 0, got_dur = 0;

	while (*p && isspace((unsigned char)*p))
		p++;
	while (*p && *p != '}') {
		if (*p != '"')
			return -1;
		p++;
		const char *ks = p;

		while (*p && *p != '"') {
			if (*p == '\\')
				return -1;
			p++;
		}
		if (*p != '"')
			return -1;
		size_t klen = (size_t)(p - ks);

		p++;
		while (*p && isspace((unsigned char)*p))
			p++;
		if (*p != ':')
			return -1;
		p++;
		while (*p && isspace((unsigned char)*p))
			p++;
		if (klen == 10 && memcmp(ks, "duration_s", 10) == 0) {
			if (got_dur)
				return -1;
			if (*p != '-' && !isdigit((unsigned char)*p))
				return -1;
			char *end = NULL;

			errno = 0;
			long long v = strtoll(p, &end, 10);

			if (end == p || errno == ERANGE)
				return -1;
			if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}')
				return -1;
			if (v < IDENTIFY_MIN_S || v > IDENTIFY_MAX_S)
				return -1;
			*out_duration_s = (int)v;
			got_dur = 1;
			p = end;
		} else if (klen == 4 && memcmp(ks, "stop", 4) == 0) {
			if (got_stop)
				return -1;
			if (!strncmp(p, "true", 4) &&
			    (!p[4] || isspace((unsigned char)p[4]) || p[4] == ',' || p[4] == '}')) {
				*out_stop = 1;
				p += 4;
			} else if (!strncmp(p, "false", 5) &&
				   (!p[5] || isspace((unsigned char)p[5]) || p[5] == ',' || p[5] == '}')) {
				*out_stop = 0;
				p += 5;
			} else {
				return -1;
			}
			got_stop = 1;
		} else {
			return -1;
		}
		while (*p && isspace((unsigned char)*p))
			p++;
		if (*p == ',') {
			p++;
			while (*p && isspace((unsigned char)*p))
				p++;
			if (*p == '}')
				return -1;
		} else if (*p != '}') {
			return -1;
		}
	}
	if (*p != '}')
		return -1;
	p++;
	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '\0')
		return -1;
	if (*out_stop && got_dur)
		return -1;
	return 0;
}

static void handle_identify(struct hub_server *h, int cidx, const char *method, const char *body)
{
	struct http_client *c = &h->clients[cidx];

	if (!strcmp(method, "GET")) {
		int rem = led_identify_read_remaining(h->cfg.led_identify_file, now_ms());
		char resp[128];
		int n = snprintf(resp, sizeof(resp),
				 "{\"ok\":true,\"active\":%s,\"remaining_s\":%d}\n",
				 rem > 0 ? "true" : "false", rem);

		set_response(c, 200, "OK", "application/json", (const uint8_t *)resp, n > 0 ? (size_t)n : 0);
		return;
	}
	if (!strcmp(method, "POST")) {
		int stop = 0, duration_s = IDENTIFY_DEFAULT_S;

		if (parse_identify_json(body, &stop, &duration_s) != 0) {
			const char *err = "{\"ok\":false,\"error\":\"duration_s must be 1..300 or stop must be true\"}\n";

			set_response(c, 400, "Bad Request", "application/json",
				     (const uint8_t *)err, strlen(err));
			return;
		}
		if (stop) {
			if (led_identify_clear(h->cfg.led_identify_file) != 0) {
				const char *err = "{\"ok\":false,\"error\":\"failed to clear identify state\"}\n";

				set_response(c, 500, "Internal Server Error", "application/json",
					     (const uint8_t *)err, strlen(err));
				return;
			}
			const char *ok = "{\"ok\":true,\"active\":false,\"remaining_s\":0}\n";

			set_response(c, 200, "OK", "application/json", (const uint8_t *)ok, strlen(ok));
			return;
		}
		uint64_t until_ms = now_ms() + (uint64_t)duration_s * 1000ull;

		if (led_identify_write_until(h->cfg.led_identify_file, until_ms) != 0) {
			const char *err = "{\"ok\":false,\"error\":\"failed to write identify state\"}\n";

			set_response(c, 500, "Internal Server Error", "application/json",
				     (const uint8_t *)err, strlen(err));
			return;
		}
		char resp[160];
		int n = snprintf(resp, sizeof(resp),
				 "{\"ok\":true,\"active\":true,\"remaining_s\":%d,\"duration_s\":%d}\n",
				 duration_s, duration_s);

		set_response(c, 200, "OK", "application/json", (const uint8_t *)resp, n > 0 ? (size_t)n : 0);
		return;
	}
	const char *ma = "{\"ok\":false,\"error\":\"method not allowed\"}\n";

	set_response(c, 405, "Method Not Allowed", "application/json", (const uint8_t *)ma, strlen(ma));
}

/* ---- Runtime Config Drawer API (/api/config/<id>, /api/config/<id>/durable) ------------------ */

static int find_service_idx(const struct hub_server *h, const char *id)
{
	if (!id || !*id)
		return -1;
	for (int i = 0; i < NUM_SERVICES; i++) {
		if (strcmp(h->cfg.svcs[i].id, id) == 0) {
			if (i == SVC_TX && (!h->cfg.svcs[i].script ||
					    access(h->cfg.svcs[i].script, X_OK) != 0))
				return -1;
			return i;
		}
	}
	return -1;
}

static void handle_config_route(struct hub_server *h, int cidx, const char *method,
				const char *sub, const char *body)
{
	struct http_client *c = &h->clients[cidx];
	char svc_id[32] = "";
	int is_durable = 0;

	const char *sl = strchr(sub, '/');

	if (sl) {
		size_t idlen = (size_t)(sl - sub);

		if (idlen == 0 || idlen >= sizeof(svc_id) || strcmp(sl, "/durable") != 0) {
			const char *nf = "{\"ok\":false,\"error\":\"not found\"}\n";

			set_response(c, 404, "Not Found", "application/json", (const uint8_t *)nf, strlen(nf));
			return;
		}
		memcpy(svc_id, sub, idlen);
		svc_id[idlen] = '\0';
		is_durable = 1;
	} else {
		if (!*sub || strlen(sub) >= sizeof(svc_id)) {
			const char *nf = "{\"ok\":false,\"error\":\"not found\"}\n";

			set_response(c, 404, "Not Found", "application/json", (const uint8_t *)nf, strlen(nf));
			return;
		}
		snprintf(svc_id, sizeof(svc_id), "%.31s", sub);
	}

	int idx = find_service_idx(h, svc_id);
	const struct cfg_svc_spec *spec = idx >= 0 ? cfg_find_service(svc_id) : NULL;

	if (idx < 0 || !spec) {
		const char *err = "{\"ok\":false,\"error\":\"unknown or unsupported service\"}\n";

		set_response(c, 404, "Not Found", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	if (!is_durable && !strcmp(method, "GET")) {
		int dur_ok = h->cfg.overrides_script && access(h->cfg.overrides_script, X_OK) == 0;
		int n = cfg_build_json(spec, h->cfg.conf_dir, h->cfg.svcs[idx].run_dir,
				       dur_ok, h->resp_buf, RESP_BUF_MAX);
		if (n > 0) {
			set_response(c, 200, "OK", "application/json", (const uint8_t *)h->resp_buf, (size_t)n);
		} else {
			const char *err = "{\"ok\":false,\"error\":\"config payload overflow\"}\n";

			set_response(c, 500, "Internal Server Error", "application/json",
				     (const uint8_t *)err, strlen(err));
		}
		return;
	}

	if (!is_durable && !strcmp(method, "POST")) {
		struct cfg_kv kvs[16];
		char perr[160] = "";
		int nkvs = cfg_parse_values_json(body, kvs, 16, perr, sizeof(perr));

		if (nkvs < 0) {
			char resp[256];
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_puts(&sb, "{\"ok\":false,\"error\":");
			sb_put_json_str(&sb, perr[0] ? perr : "invalid config payload");
			sb_puts(&sb, "}\n");
			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
			return;
		}
		int written = 0;

		if (cfg_write_override_file(spec, h->cfg.svcs[idx].run_dir, kvs, (size_t)nkvs,
					    &written, perr, sizeof(perr)) != 0) {
			char resp[256];
			struct sb sb;

			sb_init(&sb, resp, sizeof(resp));
			sb_puts(&sb, "{\"ok\":false,\"error\":");
			sb_put_json_str(&sb, perr[0] ? perr : "invalid config values");
			sb_puts(&sb, "}\n");
			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)sb.buf, sb.len);
			return;
		}
		char resp[256];
		struct sb sb;

		sb_init(&sb, resp, sizeof(resp));
		sb_puts(&sb, "{\"ok\":true,\"service\":");
		sb_put_json_str(&sb, svc_id);
		sb_printf(&sb, ",\"written\":%d,\"has_override\":%s}\n",
			  written, written > 0 ? "true" : "false");
		set_response(c, 200, "OK", "application/json", (const uint8_t *)sb.buf, sb.len);
		return;
	}

	if (is_durable && !strcmp(method, "POST")) {
		if (h->job.active) {
			const char *err = "{\"ok\":false,\"error\":\"another control action is already in progress\"}\n";

			set_response(c, 409, "Conflict", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		if (!h->cfg.overrides_script || access(h->cfg.overrides_script, X_OK) != 0) {
			const char *err = "{\"ok\":false,\"error\":\"w1700k-overrides is not available\"}\n";

			set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		if (h->cfg.durable_lock && h->cfg.durable_lock[0] && access(h->cfg.durable_lock, F_OK) == 0) {
			const char *err = "{\"ok\":false,\"error\":\"durable storage is busy, retry shortly\"}\n";

			set_response(c, 409, "Conflict", "application/json", (const uint8_t *)err, strlen(err));
			return;
		}
		char act[16] = "save";

		if (body && *body && json_find_val(body, "action") != NULL) {
			if (!json_get_str(body, "action", act, sizeof(act)) ||
			    (strcmp(act, "save") != 0 && strcmp(act, "clear") != 0)) {
				const char *err = "{\"ok\":false,\"error\":\"action must be save or clear\"}\n";

				set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
				return;
			}
		}
		int is_clear = (strcmp(act, "clear") == 0);
		char ov_path[512] = "";

		if (!is_clear) {
			if (snprintf(ov_path, sizeof(ov_path), "%s/override.conf", h->cfg.svcs[idx].run_dir) >= (int)sizeof(ov_path) ||
			    access(ov_path, R_OK) != 0) {
				const char *err = "{\"ok\":false,\"error\":\"no runtime override to save; apply settings first\"}\n";

				set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
				return;
			}
		}
		memset(&h->job, 0, sizeof(h->job));
		h->job.active = 1;
		h->job.client_idx = cidx;
		h->job.is_override = 1;
		h->job.svc_idx = idx;
		h->job.cmd = is_clear ? "clear" : "save";
		snprintf(h->job.ov_svc, sizeof(h->job.ov_svc), "%s", svc_id);
		h->job.arg2 = h->job.ov_svc;
		if (!is_clear) {
			snprintf(h->job.ov_path, sizeof(h->job.ov_path), "%s", ov_path);
			h->job.arg3 = h->job.ov_path;
		}
		h->job.pid = -1;
		h->job.pipe_fd = -1;
		c->mode = CLI_WAIT_ACTION;
		c->mode_start_ms = now_ms();
		job_spawn_step(h);
		return;
	}

	const char *ma = "{\"ok\":false,\"error\":\"method not allowed\"}\n";

	set_response(c, 405, "Method Not Allowed", "application/json", (const uint8_t *)ma, strlen(ma));
}

/* ---- Single-Origin Non-Blocking Reverse Proxy (/svc/<id>/...) -------------------------------- */

static int proxy_header_val(const char *req, const char *hdr_end, const char *name,
			    char *out, size_t cap)
{
	size_t nlen = strlen(name);
	const char *line = strstr(req, "\r\n");

	while (line && line < hdr_end) {
		line += 2;
		if (line >= hdr_end)
			break;
		const char *eol = strstr(line, "\r\n");

		if (!eol || eol > hdr_end)
			eol = hdr_end;
		size_t llen = (size_t)(eol - line);

		if (llen > nlen + 1 && strncasecmp(line, name, nlen) == 0 && line[nlen] == ':') {
			const char *v = line + nlen + 1;

			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			size_t vlen = (size_t)(eol - v);

			while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t'))
				vlen--;
			if (vlen == 0 || vlen >= cap)
				return 0;
			for (size_t i = 0; i < vlen; i++) {
				unsigned char ch = (unsigned char)v[i];

				if (ch < 0x20 || ch >= 0x7f)
					return 0;
			}
			memcpy(out, v, vlen);
			out[vlen] = '\0';
			return 1;
		}
		line = eol;
	}
	return 0;
}

static int proxy_safe_subpath(const char *sub)
{
	if (!sub || sub[0] != '/')
		return 0;
	size_t len = strlen(sub);

	if (len > 440)
		return 0;
	const char *q = strchr(sub, '?');
	size_t plen = q ? (size_t)(q - sub) : len;

	for (size_t i = 0; i < len; i++) {
		unsigned char ch = (unsigned char)sub[i];

		if (ch <= 0x20 || ch >= 0x7f)
			return 0;
	}
	/* Reject path traversal ("..", "%2e", "%2f", backslash) in path portion */
	for (size_t i = 0; i < plen; i++) {
		if (sub[i] == '\\')
			return 0;
		if (sub[i] == '.' && i + 1 < plen && sub[i + 1] == '.') {
			int left_ok = (i == 0 || sub[i - 1] == '/');
			int right_ok = (i + 2 == plen || sub[i + 2] == '/');

			if (left_ok && right_ok)
				return 0;
		}
		if (sub[i] == '%' && i + 2 < plen) {
			int h1 = tolower((unsigned char)sub[i + 1]);
			int h2 = tolower((unsigned char)sub[i + 2]);

			if ((h1 == '2' && (h2 == 'e' || h2 == 'f')) ||
			    (h1 == '5' && h2 == 'c') ||
			    (h1 == '0' && (h2 == '0' || h2 == 'a' || h2 == 'd')))
				return 0;
		}
	}
	return 1;
}

static uint32_t proxy_primary_ip(const struct hub_server *h)
{
	if (h->addr.sin_addr.s_addr == htonl(INADDR_ANY))
		return htonl(INADDR_LOOPBACK);
	return h->addr.sin_addr.s_addr;
}

static int proxy_open_upstream(uint32_t ip_be, uint16_t port, int *connected_now)
{
	*connected_now = 0;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	int one = 1;

	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = ip_be;
	int r = connect(fd, (const struct sockaddr *)&sa, sizeof(sa));

	if (r == 0) {
		*connected_now = 1;
		return fd;
	}
	if (errno == EINPROGRESS)
		return fd;
	close(fd);
	return -1;
}

static void proxy_fail_502(struct http_client *c)
{
	if (c->up_fd >= 0) {
		close(c->up_fd);
		c->up_fd = -1;
	}
	free(c->up_req);
	c->up_req = NULL;
	free(c->up_buf);
	c->up_buf = NULL;
	const char *err = "{\"ok\":false,\"error\":\"upstream service unavailable\"}\n";

	set_response(c, 502, "Bad Gateway", "application/json", (const uint8_t *)err, strlen(err));
}

static void start_proxy(struct hub_server *h, int cidx, const char *method,
			const char *raw_target, const char *hdr_end, size_t body_len)
{
	struct http_client *c = &h->clients[cidx];

	if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0 &&
	    strcmp(method, "POST") != 0 && strcmp(method, "PUT") != 0 &&
	    strcmp(method, "DELETE") != 0) {
		const char *err = "{\"ok\":false,\"error\":\"method not allowed\"}\n";

		set_response(c, 405, "Method Not Allowed", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	const char *rest = raw_target + 5;	/* after "/svc/" */
	const char *sl = strchr(rest, '/');
	const char *qm = strchr(rest, '?');
	const char *id_end = sl;

	if (!id_end || (qm && qm < id_end))
		id_end = qm;
	size_t id_len = id_end ? (size_t)(id_end - rest) : strlen(rest);
	char svc_id[32];

	if (id_len == 0 || id_len >= sizeof(svc_id)) {
		const char *nf = "{\"ok\":false,\"error\":\"unknown service\"}\n";

		set_response(c, 404, "Not Found", "application/json", (const uint8_t *)nf, strlen(nf));
		return;
	}
	memcpy(svc_id, rest, id_len);
	svc_id[id_len] = '\0';

	/* Strict allowlist: ONLY known local HTTP SPA services (never TX raw TCP :7702 or arbitrary host). */
	int idx = find_service_idx(h, svc_id);

	if (idx < 0 || idx == SVC_TX || h->cfg.svcs[idx].spa_port <= 0) {
		const char *nf = "{\"ok\":false,\"error\":\"unknown or non-HTTP service\"}\n";

		set_response(c, 404, "Not Found", "application/json", (const uint8_t *)nf, strlen(nf));
		return;
	}

	/* Redirect /svc/<id> (no trailing slash) -> /svc/<id>/ so relative SPA URLs resolve cleanly. */
	if (!sl || (qm && qm < sl)) {
		if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
			const char *nf = "{\"ok\":false,\"error\":\"trailing slash required\"}\n";

			set_response(c, 404, "Not Found", "application/json", (const uint8_t *)nf, strlen(nf));
			return;
		}
		char rdr[256];
		int rlen = snprintf(rdr, sizeof(rdr),
				    "HTTP/1.1 302 Found\r\n"
				    "Location: /svc/%s/\r\n"
				    "Content-Length: 0\r\n"
				    "Connection: close\r\n\r\n", svc_id);
		if (rlen <= 0 || (size_t)rlen >= sizeof(rdr)) {
			close_client(h, cidx);
			return;
		}
		uint8_t *buf = malloc((size_t)rlen);

		free(c->resp_heap);
		c->resp_heap = buf;
		c->resp_ptr = buf;
		c->resp_len = buf ? (size_t)rlen : 0;
		c->resp_sent = 0;
		if (buf)
			memcpy(buf, rdr, (size_t)rlen);
		c->mode = CLI_RESP;
		c->mode_start_ms = now_ms();
		return;
	}

	if (!proxy_safe_subpath(sl)) {
		const char *err = "{\"ok\":false,\"error\":\"invalid proxy path\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	uint16_t port = (uint16_t)h->cfg.svcs[idx].spa_port;
	char ct[128] = "", acc[128] = "", lei[128] = "";
	int has_ct = proxy_header_val(c->req, hdr_end, "Content-Type", ct, sizeof(ct));
	int has_acc = proxy_header_val(c->req, hdr_end, "Accept", acc, sizeof(acc));
	int has_lei = proxy_header_val(c->req, hdr_end, "Last-Event-ID", lei, sizeof(lei));

	char hdr[1024];
	struct sb sb;

	sb_init(&sb, hdr, sizeof(hdr));
	sb_printf(&sb, "%s %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n",
		  method, sl, (unsigned)port);
	if (has_ct)
		sb_printf(&sb, "Content-Type: %s\r\n", ct);
	if (has_acc)
		sb_printf(&sb, "Accept: %s\r\n", acc);
	if (has_lei)
		sb_printf(&sb, "Last-Event-ID: %s\r\n", lei);
	if (body_len > 0)
		sb_printf(&sb, "Content-Length: %zu\r\n", body_len);
	sb_puts(&sb, "\r\n");
	if (sb.truncated) {
		const char *err = "{\"ok\":false,\"error\":\"proxy header overflow\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}

	uint8_t *req_buf = malloc(sb.len + body_len);
	uint8_t *up_buf = malloc(PROXY_BUF_SIZE);

	if (!req_buf || !up_buf) {
		free(req_buf);
		free(up_buf);
		proxy_fail_502(c);
		return;
	}
	memcpy(req_buf, sb.buf, sb.len);
	if (body_len > 0)
		memcpy(req_buf + sb.len, hdr_end + 4, body_len);

	uint32_t ip = proxy_primary_ip(h);
	int connected = 0;
	int ufd = proxy_open_upstream(ip, port, &connected);
	uint8_t fb_tried = (ip == htonl(INADDR_LOOPBACK)) ? 1 : 0;

	if (ufd < 0 && !fb_tried) {
		fb_tried = 1;
		ufd = proxy_open_upstream(htonl(INADDR_LOOPBACK), port, &connected);
	}
	if (ufd < 0) {
		free(req_buf);
		free(up_buf);
		proxy_fail_502(c);
		return;
	}

	c->up_fd = ufd;
	c->up_svc_idx = idx;
	c->up_port = port;
	c->up_fallback_tried = fb_tried;
	c->up_eof = 0;
	c->up_sent_any = 0;
	c->up_req = req_buf;
	c->up_req_len = sb.len + body_len;
	c->up_req_sent = 0;
	c->up_buf = up_buf;
	c->up_buf_off = 0;
	c->up_buf_len = 0;
	c->mode = connected ? CLI_PROXY_STREAM : CLI_PROXY_CONNECT;
	c->mode_start_ms = now_ms();
	c->up_last_io_ms = c->mode_start_ms;
}

static void step_proxy(struct hub_server *h, int cidx, uint64_t now,
		       short *out_cli_ev, short *out_up_ev)
{
	struct http_client *c = &h->clients[cidx];

	*out_cli_ev = 0;
	*out_up_ev = 0;

	if (c->mode == CLI_PROXY_CONNECT) {
		struct pollfd p = { .fd = c->up_fd, .events = POLLOUT };
		int pr = poll(&p, 1, 0);

		if (pr > 0) {
			int so_err = 0;
			socklen_t slen = sizeof(so_err);

			if (getsockopt(c->up_fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
				if (!c->up_fallback_tried) {
					close(c->up_fd);
					c->up_fallback_tried = 1;
					int connected = 0;

					c->up_fd = proxy_open_upstream(htonl(INADDR_LOOPBACK), c->up_port, &connected);
					if (c->up_fd >= 0) {
						c->mode = connected ? CLI_PROXY_STREAM : CLI_PROXY_CONNECT;
						c->mode_start_ms = now;
						c->up_last_io_ms = now;
						if (c->mode == CLI_PROXY_CONNECT) {
							*out_up_ev = POLLOUT;
							return;
						}
					} else {
						proxy_fail_502(c);
						return;
					}
				} else {
					proxy_fail_502(c);
					return;
				}
			} else {
				c->mode = CLI_PROXY_STREAM;
				c->up_last_io_ms = now;
			}
		} else if (now >= c->mode_start_ms && now - c->mode_start_ms >= PROXY_CONNECT_TIMEOUT_MS) {
			proxy_fail_502(c);
			return;
		} else {
			*out_up_ev = POLLOUT;
			return;
		}
	}

	if (c->mode != CLI_PROXY_STREAM)
		return;

	/* Drain unexpected client bytes (prevent POLLIN busy-spin) & detect disconnect immediately. */
	for (int d = 0; d < 8; d++) {
		char drain[256];
		ssize_t dn = recv(c->fd, drain, sizeof(drain), 0);

		if (dn > 0)
			continue;
		if (dn == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
			close_client(h, cidx);
			return;
		}
		break;
	}

	/* 1. Forward reconstructed request to upstream */
	while (c->up_fd >= 0 && c->up_req_sent < c->up_req_len) {
		ssize_t n = send(c->up_fd, c->up_req + c->up_req_sent,
				 c->up_req_len - c->up_req_sent, MSG_NOSIGNAL);
		if (n > 0) {
			c->up_req_sent += (size_t)n;
			c->up_last_io_ms = now;
		} else if (n < 0 && errno == EINTR) {
			continue;
		} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			break;
		} else {
			if (!c->up_sent_any)
				proxy_fail_502(c);
			else
				close_client(h, cidx);
			return;
		}
	}

	/* 2. Pump upstream -> buffer -> client (zero buffering lag for SSE/MJPEG) */
	for (int iter = 0; iter < 8; iter++) {
		if (c->up_buf_off == c->up_buf_len) {
			c->up_buf_off = 0;
			c->up_buf_len = 0;
		}
		int progressed = 0;

		if (c->up_fd >= 0 && !c->up_eof && c->up_buf_len < PROXY_BUF_SIZE) {
			ssize_t n = recv(c->up_fd, c->up_buf + c->up_buf_len,
					 PROXY_BUF_SIZE - c->up_buf_len, 0);
			if (n > 0) {
				c->up_buf_len += (size_t)n;
				c->up_last_io_ms = now;
				progressed = 1;
			} else if (n == 0) {
				c->up_eof = 1;
				close(c->up_fd);
				c->up_fd = -1;
			} else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
				c->up_eof = 1;
				close(c->up_fd);
				c->up_fd = -1;
			}
		}
		while (c->up_buf_off < c->up_buf_len) {
			ssize_t n = send(c->fd, c->up_buf + c->up_buf_off,
					 c->up_buf_len - c->up_buf_off, MSG_NOSIGNAL);
			if (n > 0) {
				c->up_buf_off += (size_t)n;
				c->up_sent_any = 1;
				c->up_last_io_ms = now;
				progressed = 1;
			} else if (n < 0 && errno == EINTR) {
				continue;
			} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
				break;
			} else {
				close_client(h, cidx);
				return;
			}
		}
		if (c->up_buf_off == c->up_buf_len) {
			c->up_buf_off = 0;
			c->up_buf_len = 0;
		}
		if (!progressed)
			break;
	}

	if (c->up_eof && c->up_buf_off == c->up_buf_len) {
		if (!c->up_sent_any)
			proxy_fail_502(c);
		else
			close_client(h, cidx);
		return;
	}

	if (now >= c->up_last_io_ms && now - c->up_last_io_ms >= PROXY_IDLE_TIMEOUT_MS) {
		close_client(h, cidx);
		return;
	}

	*out_cli_ev = POLLIN | (c->up_buf_off < c->up_buf_len ? POLLOUT : 0);
	if (c->up_fd >= 0) {
		*out_up_ev = (c->up_req_sent < c->up_req_len ? POLLOUT : 0) |
			     (!c->up_eof && c->up_buf_len < PROXY_BUF_SIZE ? POLLIN : 0);
	}
}

static int query_param_eq(const char *query, const char *key, const char *val)
{
	if (!query || !*query)
		return 0;
	size_t klen = strlen(key), vlen = strlen(val);
	const char *p = query;

	while (*p) {
		if (strncmp(p, key, klen) == 0 && p[klen] == '=' &&
		    strncmp(p + klen + 1, val, vlen) == 0 &&
		    (p[klen + 1 + vlen] == '\0' || p[klen + 1 + vlen] == '&'))
			return 1;
		const char *amp = strchr(p, '&');

		if (!amp)
			break;
		p = amp + 1;
	}
	return 0;
}

static int query_param_tail(const char *query, int *out_tail)
{
	*out_tail = LOGS_DEFAULT_TAIL;
	if (!query || !*query)
		return 0;
	const char *p = query;

	while (*p) {
		const char *amp = strchr(p, '&');
		size_t plen = amp ? (size_t)(amp - p) : strlen(p);

		if (plen >= 5 && strncmp(p, "tail=", 5) == 0) {
			const char *v = p + 5;
			size_t vlen = plen - 5;

			if (vlen == 0 || vlen > 6)
				return -1;
			long val = 0;

			for (size_t i = 0; i < vlen; i++) {
				if (!isdigit((unsigned char)v[i]))
					return -1;
				val = val * 10 + (long)(v[i] - '0');
			}
			if (val <= 0)
				return -1;
			*out_tail = (val > LOGS_MAX_TAIL) ? LOGS_MAX_TAIL : (int)val;
			return 0;
		}
		if (!amp)
			break;
		p = amp + 1;
	}
	return 0;
}

static void handle_logs_route(struct hub_server *h, int cidx, const char *method,
			      const char *sub, const char *query)
{
	struct http_client *c = &h->clients[cidx];

	if (strcmp(method, "GET") != 0) {
		const char *ma = "{\"ok\":false,\"error\":\"method not allowed\"}\n";

		set_response(c, 405, "Method Not Allowed", "application/json", (const uint8_t *)ma, strlen(ma));
		return;
	}
	if (!sub || !*sub || strchr(sub, '/') || strchr(sub, '\\') ||
	    strchr(sub, '%') || strstr(sub, "..")) {
		const char *err = "{\"ok\":false,\"error\":\"invalid service id\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	int tx_ok = h->cfg.svcs[SVC_TX].script && access(h->cfg.svcs[SVC_TX].script, X_OK) == 0;

	if (!logs_valid_service_id(sub, tx_ok)) {
		const char *nf = "{\"ok\":false,\"error\":\"unknown service\"}\n";

		set_response(c, 404, "Not Found", "application/json", (const uint8_t *)nf, strlen(nf));
		return;
	}
	int tail = LOGS_DEFAULT_TAIL;

	if (query_param_tail(query, &tail) != 0) {
		const char *err = "{\"ok\":false,\"error\":\"invalid tail parameter\"}\n";

		set_response(c, 400, "Bad Request", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	if (!h->resp_buf) {
		const char *err = "{\"ok\":false,\"error\":\"logs out of memory\"}\n";

		set_response(c, 500, "Internal Server Error", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	int len = logs_build_json(h->cfg.logs_dir, sub, tx_ok, tail, (int64_t)time(NULL),
				  h->resp_buf, RESP_BUF_MAX);
	if (len <= 0) {
		const char *err = "{\"ok\":false,\"error\":\"logs payload overflow\"}\n";

		set_response(c, 500, "Internal Server Error", "application/json", (const uint8_t *)err, strlen(err));
		return;
	}
	set_response(c, 200, "OK", "application/json", (const uint8_t *)h->resp_buf, (size_t)len);
}

static void handle_diag(struct hub_server *h, int cidx, const char *query)
{
	struct http_client *c = &h->clients[cidx];
	int want_txt = query_param_eq(query, "format", "txt");
	int want_dl = query_param_eq(query, "download", "1");

	if (!h->resp_buf) {
		const char *err = "{\"error\":\"diag out of memory\"}\n";

		set_response(c, 500, "Internal Server Error", "application/json",
			     (const uint8_t *)err, strlen(err));
		return;
	}

	const char *pnames[NUM_SERVICES + 1];
	int prun[NUM_SERVICES + 1];

	for (int i = 0; i < NUM_SERVICES; i++)
		pnames[i] = h->cfg.svcs[i].daemon;
	pnames[NUM_SERVICES] = "mt7996-stream";
	scan_running_procs(pnames, NUM_SERVICES + 1, prun);

	struct diag_svc_in svcs[NUM_SERVICES];
	const char *states[NUM_SERVICES];
	int n_svcs = 0;

	for (int i = 0; i < NUM_SERVICES; i++) {
		const struct service_cfg *sc = &h->cfg.svcs[i];

		if (i == SVC_TX && (!sc->script || access(sc->script, X_OK) != 0))
			continue;
		int running = (i == SVC_SDR) ? (prun[SVC_SDR] || prun[NUM_SERVICES]) : prun[i];
		int held = file_exists(sc->run_dir, "hold");
		int wanted = file_exists(sc->run_dir, "wanted");

		states[n_svcs] = running ? (i == SVC_SDR ? "streaming" : "running")
					 : (held ? "stopped" : (wanted ? "starting" : "not running"));
		svcs[n_svcs] = (struct diag_svc_in){
			.id = sc->id, .daemon = sc->daemon, .state = states[n_svcs],
			.running = running, .held = held,
		};
		n_svcs++;
	}

	struct diag_sys_in sys_in = {
		.cpu_valid = h->cpu.ready,
		.cpu_pct = h->cpu.total_pct,
		.ota_pending = h->health.ota_pending,
		.ota_known = h->health.ota_known,
		.self_pid = (long)getpid(),
	};
	struct diag_paths dp = {
		.root = h->cfg.diag_root,
		.hwmon_dir = h->cfg.health.hwmon_dir,
		.work_dir = h->cfg.health.work_dir,
		.net_dir = h->cfg.health.net_dir,
		.state_file = h->cfg.state_file,
		.board_file = h->cfg.health.board_file,
		.meminfo_file = h->cfg.health.meminfo_file,
		.uptime_file = h->cfg.health.uptime_file,
	};

	int len = diag_build(&dp, &sys_in, svcs, n_svcs, want_txt, h->resp_buf, RESP_BUF_MAX);

	if (len <= 0) {
		const char *err = "{\"error\":\"diag payload overflow\"}\n";

		set_response(c, 500, "Internal Server Error", "application/json",
			     (const uint8_t *)err, strlen(err));
		return;
	}
	const char *ctype = want_txt ? "text/plain; charset=utf-8" : "application/json";
	const char *cd = want_dl
		? (want_txt ? "Content-Disposition: attachment; filename=\"w1700k-diag.txt\"\r\n"
			    : "Content-Disposition: attachment; filename=\"w1700k-diag.json\"\r\n")
		: NULL;

	set_response_ex(c, 200, "OK", ctype, cd, (const uint8_t *)h->resp_buf, (size_t)len);
}

static void handle_request(struct hub_server *h, int cidx, size_t body_len)
{
	struct http_client *c = &h->clients[cidx];
	char method[16] = "", raw_target[512] = "", path[512] = "";
	const char *hdr_end = strstr(c->req, "\r\n\r\n");

	if (!hdr_end)
		return;
	if (sscanf(c->req, "%15s %511s", method, raw_target) != 2) {
		set_response(c, 400, "Bad Request", "text/plain", (const uint8_t *)"bad request\n", 12);
		return;
	}
	snprintf(path, sizeof(path), "%s", raw_target);
	char *q = strchr(path, '?');

	if (q)
		*q = '\0';
	h->requests++;

	if (!strcmp(method, "OPTIONS")) {
		const char *resp =
			"HTTP/1.1 204 No Content\r\n"
			"Access-Control-Allow-Origin: *\r\n"
			"Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
			"Access-Control-Allow-Headers: Content-Type\r\n"
			"Connection: close\r\n\r\n";
		size_t rlen = strlen(resp);
		uint8_t *buf = malloc(rlen);

		free(c->resp_heap);
		c->resp_heap = buf;
		c->resp_ptr = buf;
		c->resp_len = buf ? rlen : 0;
		c->resp_sent = 0;
		if (buf)
			memcpy(buf, resp, rlen);
		c->mode = CLI_RESP;
		c->mode_start_ms = now_ms();
		return;
	}

	if (strncmp(raw_target, "/svc/", 5) == 0) {
		start_proxy(h, cidx, method, raw_target, hdr_end, body_len);
		return;
	}

	if (!strcmp(method, "GET") && (!strcmp(path, "/") || !strcmp(path, "/index.html"))) {
		set_response(c, 200, "OK", "text/html; charset=utf-8", hub_web_index_html, hub_web_index_html_len);
		return;
	}

	if (!strcmp(method, "GET") && (!strcmp(path, "/api/services") || !strcmp(path, "/api/status"))) {
		char *body = h->resp_buf;
		int blen = 0;

		if (body)
			blen = build_services_json(h, body, RESP_BUF_MAX);
		if (body && blen > 0) {
			set_response(c, 200, "OK", "application/json", (const uint8_t *)body, (size_t)blen);
		} else {
			const char *err = "{\"error\":\"status payload overflow\"}\n";

			set_response(c, 500, "Internal Server Error", "application/json",
				     (const uint8_t *)err, strlen(err));
		}
		return;
	}

	if (!strcmp(method, "GET") && !strcmp(path, "/api/diag")) {
		const char *qs = strchr(raw_target, '?');

		handle_diag(h, cidx, qs ? qs + 1 : NULL);
		return;
	}

	if (!strcmp(method, "POST") && !strcmp(path, "/api/action")) {
		handle_action(h, cidx, hdr_end + 4);
		return;
	}

	if (!strcmp(method, "POST") && !strcmp(path, "/api/handoff")) {
		handle_handoff(h, cidx, hdr_end + 4);
		return;
	}

	if (!strcmp(method, "POST") && !strcmp(path, "/api/ota/confirm")) {
		handle_ota_confirm(h, cidx);
		return;
	}

	if (!strcmp(method, "POST") && !strcmp(path, "/api/thermal")) {
		handle_thermal(h, cidx, hdr_end + 4);
		return;
	}

	if (!strcmp(path, "/api/led")) {
		handle_led(h, cidx, method, hdr_end + 4);
		return;
	}

	if (!strcmp(path, "/api/identify")) {
		handle_identify(h, cidx, method, hdr_end + 4);
		return;
	}

	if (strncmp(path, "/api/config/", 12) == 0) {
		handle_config_route(h, cidx, method, path + 12, hdr_end + 4);
		return;
	}

	if (strncmp(path, "/api/logs/", 10) == 0) {
		const char *qs = strchr(raw_target, '?');

		handle_logs_route(h, cidx, method, path + 10, qs ? qs + 1 : NULL);
		return;
	}

	const char *nf = "{\"error\":\"not found\"}\n";

	set_response(c, 404, "Not Found", "application/json", (const uint8_t *)nf, strlen(nf));
}

static void step_client(struct hub_server *h, int cidx, uint64_t now,
			short *out_cli_ev, short *out_up_ev)
{
	struct http_client *c = &h->clients[cidx];

	*out_cli_ev = 0;
	*out_up_ev = 0;

	if (c->mode == CLI_REQ) {
		if (now >= c->mode_start_ms && now - c->mode_start_ms >= REQ_TIMEOUT_MS) {
			close_client(h, cidx);
			return;
		}
		ssize_t n = recv(c->fd, c->req + c->req_len, sizeof(c->req) - 1 - c->req_len, 0);

		if (n > 0) {
			c->req_len += (size_t)n;
			c->req[c->req_len] = '\0';
			const char *hdr_end = strstr(c->req, "\r\n\r\n");

			if (hdr_end) {
				size_t content_len = 0;
				size_t hdr_len = (size_t)((hdr_end + 4) - c->req);
				size_t have_body = c->req_len - hdr_len;
				int hrc = parse_headers(c->req, hdr_end, &content_len);

				if (hrc == -2) {
					set_response(c, 501, "Not Implemented", "text/plain",
						     (const uint8_t *)"transfer-encoding not supported\n", 32);
				} else if (hrc < 0) {
					set_response(c, 400, "Bad Request", "text/plain",
						     (const uint8_t *)"bad content-length\n", 19);
				} else if (content_len > sizeof(c->req) - 1 - hdr_len) {
					set_response(c, 413, "Payload Too Large", "text/plain",
						     (const uint8_t *)"too large\n", 10);
				} else if (have_body >= content_len) {
					/* NUL-terminate strictly at Content-Length boundary (no pipelined bleed). */
					c->req[hdr_len + content_len] = '\0';
					handle_request(h, cidx, content_len);
				}
			} else if (c->req_len >= sizeof(c->req) - 1) {
				set_response(c, 413, "Payload Too Large", "text/plain",
					     (const uint8_t *)"too large\n", 10);
			}
		} else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
			close_client(h, cidx);
			return;
		}
	}

	if (c->mode == CLI_WAIT_ACTION)
		return;	/* waiting for async job_step(); don't poll POLLIN/POLLOUT */

	if (c->mode == CLI_PROXY_CONNECT || c->mode == CLI_PROXY_STREAM) {
		step_proxy(h, cidx, now, out_cli_ev, out_up_ev);
		if (c->fd < 0 || c->mode != CLI_RESP)
			return;
	}

	if (c->mode == CLI_RESP) {
		if (now >= c->mode_start_ms && now - c->mode_start_ms >= RESP_TIMEOUT_MS) {
			close_client(h, cidx);
			return;
		}
		while (c->resp_sent < c->resp_len) {
			ssize_t n = send(c->fd, c->resp_ptr + c->resp_sent, c->resp_len - c->resp_sent, MSG_NOSIGNAL);

			if (n <= 0) {
				if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
					*out_cli_ev = POLLOUT;
					return;
				}
				close_client(h, cidx);
				return;
			}
			c->resp_sent += (size_t)n;
		}
		close_client(h, cidx);
		return;
	}
	*out_cli_ev = POLLIN;
}

static void accept_clients(struct hub_server *h)
{
	for (;;) {
		int fd = accept4(h->listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
		int one = 1;
		struct http_client *c = NULL;

		if (fd < 0)
			return;
		for (int i = 0; i < HTTP_CLIENTS_MAX && !c; i++)
			if (h->clients[i].fd < 0)
				c = &h->clients[i];
		if (!c) {
			close(fd);
			continue;
		}
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		memset(c, 0, sizeof(*c));
		c->fd = fd;
		c->up_fd = -1;
		c->mode = CLI_REQ;
		c->mode_start_ms = now_ms();
	}
}

/* ---- CLI parsing & main ---------------------------------------------------------------------- */

static int parse_port(const char *opt, const char *v, int *out)
{
	char *end = NULL;
	long x;

	errno = 0;
	x = strtol(v, &end, 10);
	if (end == v || *end != '\0' || errno == ERANGE || x < 0 || x > 65535) {
		say("%s: expected port in [0, 65535]", opt);
		return -1;
	}
	*out = (int)x;
	return 0;
}

static int valid_iface_name(const char *s)
{
	if (!s || !*s || strcmp(s, ".") == 0 || strcmp(s, "..") == 0)
		return 0;
	for (const char *p = s; *p; p++) {
		unsigned char ch = (unsigned char)*p;

		if (!isalnum(ch) && ch != '-' && ch != '_' && ch != '.')
			return 0;
	}
	return 1;
}

static int usage(void)
{
	fprintf(stderr,
		"usage: w1700k-hubd [--listen ADDRESS] [--port N] [--state FILE] [--status FILE] [--port-file FILE]\n"
		"       [--ota-script PATH] [--ota-confirmed-file PATH] [--durable-lock PATH] [--ota-poll-ms N]\n"
		"       [--conf-dir DIR] [--overrides-script PATH] [--logs-dir DIR]\n"
		"       [--hwmon-dir DIR] [--meminfo-file FILE] [--work-dir DIR] [--net-dir DIR] [--net-iface NAME]\n"
		"       [--board-file FILE] [--serial-file FILE] [--proc-mtd FILE] [--mtd-dir DIR] [--uptime-file FILE] [--health-ms N]\n"
		"       [--thermal-etc PATH] [--thermal-run PATH] [--reset-bin PATH] [--radio-dev PATH]\n"
		"       [--led-etc PATH] [--led-run-mode PATH] [--led-hints-dir DIR] [--led-identify-file PATH]\n"
		"       [--sniffer-script PATH] [--sniffer-run DIR] [--sniffer-port N]\n"
		"       [--sigwatch-script PATH] [--sigwatch-run DIR] [--sigwatch-port N]\n"
		"       [--gps-script PATH] [--efr32-script PATH] [--gpsview-script PATH] [--gpsview-run DIR] [--gpsview-port N] [--gpsview-raw-port N]\n"
		"       [--elrs-script PATH] [--elrs-run DIR] [--elrs-port N]\n"
		"       [--esb-script PATH] [--esb-run DIR] [--esb-pcap-port N] [--esb-http-port N]\n"
		"       [--esb-video-script PATH] [--esb-video-run DIR] [--esb-video-port N]\n"
		"       [--droneid-script PATH] [--droneid-run DIR] [--droneid-port N]\n"
		"       [--spectrum-script PATH] [--spectrum-run DIR] [--spectrum-port N]\n"
		"       [--radar-script PATH] [--radar-run DIR] [--radar-port N]\n"
		"       [--sdr-script PATH] [--sdr-run DIR] [--sdr-port N]\n"
		"       [--tx-script PATH] [--tx-run DIR] [--tx-iq-port N] [--tx-ctl-port N]\n");
	return 2;
}

static int parse_args(int argc, char **argv, struct hub_cfg *c)
{
	for (int i = 1; i < argc; i += 2) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;

		if (!v)
			return -1;
		if (!strcmp(a, "--listen")) {
			struct in_addr addr;

			if (inet_pton(AF_INET, v, &addr) != 1) {
				say("--listen: invalid IPv4 address '%s'", v);
				return -1;
			}
			c->listen = v;
		} else if (!strcmp(a, "--port")) {
			if (parse_port(a, v, &c->port))
				return -1;
		} else if (!strcmp(a, "--state")) {
			c->state_file = v;
		} else if (!strcmp(a, "--status")) {
			c->status_file = v;
		} else if (!strcmp(a, "--port-file")) {
			c->port_file = v;
		} else if (!strcmp(a, "--gps-script")) {
			c->gps_script = v;
		} else if (!strcmp(a, "--efr32-script")) {
			c->efr32_script = v;
		} else if (!strcmp(a, "--ota-script")) {
			c->ota_script = v;
		} else if (!strcmp(a, "--ota-confirmed-file")) {
			c->ota_confirmed_file = v;
		} else if (!strcmp(a, "--durable-lock")) {
			c->durable_lock = v;
		} else if (!strcmp(a, "--conf-dir")) {
			c->conf_dir = v;
		} else if (!strcmp(a, "--overrides-script")) {
			c->overrides_script = v;
		} else if (!strcmp(a, "--ota-poll-ms")) {
			char *end = NULL;

			errno = 0;
			long ms = strtol(v, &end, 10);

			if (end == v || *end != '\0' || errno == ERANGE || ms < 100 || ms > 86400000l) {
				say("--ota-poll-ms: expected integer in [100, 86400000]");
				return -1;
			}
			c->ota_poll_idle_ms = (uint64_t)ms;
			c->ota_poll_pending_ms = (uint64_t)ms;
		} else if (!strcmp(a, "--hwmon-dir")) {
			c->health.hwmon_dir = v;
		} else if (!strcmp(a, "--meminfo-file")) {
			c->health.meminfo_file = v;
		} else if (!strcmp(a, "--work-dir")) {
			c->health.work_dir = v;
		} else if (!strcmp(a, "--net-dir")) {
			c->health.net_dir = v;
		} else if (!strcmp(a, "--net-iface")) {
			if (!valid_iface_name(v)) {
				say("--net-iface: invalid interface name '%s'", v);
				return -1;
			}
			c->health.net_iface = v;
		} else if (!strcmp(a, "--board-file")) {
			c->health.board_file = v;
		} else if (!strcmp(a, "--uptime-file")) {
			c->health.uptime_file = v;
		} else if (!strcmp(a, "--diag-root")) {
			c->diag_root = v;
		} else if (!strcmp(a, "--logs-dir")) {
			c->logs_dir = v;
		} else if (!strcmp(a, "--thermal-etc")) {
			c->thermal_etc_conf = v;
		} else if (!strcmp(a, "--thermal-run")) {
			c->thermal_run_conf = v;
		} else if (!strcmp(a, "--reset-bin")) {
			c->reset_bin = v;
		} else if (!strcmp(a, "--radio-dev")) {
			c->radio_dev = v;
		} else if (!strcmp(a, "--led-etc")) {
			c->led_etc_conf = v;
		} else if (!strcmp(a, "--led-run-mode")) {
			c->led_run_mode = v;
		} else if (!strcmp(a, "--led-hints-dir")) {
			c->led_hints_dir = v;
		} else if (!strcmp(a, "--led-identify-file")) {
			c->led_identify_file = v;
		} else if (!strcmp(a, "--serial-file")) {
			c->serial_file = v;
		} else if (!strcmp(a, "--proc-mtd")) {
			c->proc_mtd = v;
		} else if (!strcmp(a, "--mtd-dir")) {
			c->mtd_dir = v;
		} else if (!strcmp(a, "--health-ms")) {
			char *end = NULL;

			errno = 0;
			long ms = strtol(v, &end, 10);

			if (end == v || *end != '\0' || errno == ERANGE || ms < 100 || ms > 60000l) {
				say("--health-ms: expected integer in [100, 60000]");
				return -1;
			}
			c->health_interval_ms = (uint64_t)ms;
		} else if (!strcmp(a, "--sniffer-script")) {
			c->svcs[SVC_SNIFFER].script = v;
		} else if (!strcmp(a, "--sniffer-run")) {
			c->svcs[SVC_SNIFFER].run_dir = v;
		} else if (!strcmp(a, "--sniffer-port")) {
			if (parse_port(a, v, &c->svcs[SVC_SNIFFER].pcap_port))
				return -1;
		} else if (!strcmp(a, "--sigwatch-script")) {
			c->svcs[SVC_SIGWATCH].script = v;
		} else if (!strcmp(a, "--sigwatch-run")) {
			c->svcs[SVC_SIGWATCH].run_dir = v;
		} else if (!strcmp(a, "--sigwatch-port")) {
			if (parse_port(a, v, &c->svcs[SVC_SIGWATCH].spa_port))
				return -1;
		} else if (!strcmp(a, "--gpsview-script")) {
			c->svcs[SVC_GPSVIEW].script = v;
		} else if (!strcmp(a, "--gpsview-run")) {
			c->svcs[SVC_GPSVIEW].run_dir = v;
		} else if (!strcmp(a, "--gpsview-port")) {
			if (parse_port(a, v, &c->svcs[SVC_GPSVIEW].spa_port))
				return -1;
		} else if (!strcmp(a, "--gpsview-raw-port")) {
			if (parse_port(a, v, &c->svcs[SVC_GPSVIEW].pcap_port))
				return -1;
		} else if (!strcmp(a, "--elrs-script")) {
			c->svcs[SVC_ELRS].script = v;
		} else if (!strcmp(a, "--elrs-run")) {
			c->svcs[SVC_ELRS].run_dir = v;
		} else if (!strcmp(a, "--elrs-port")) {
			if (parse_port(a, v, &c->svcs[SVC_ELRS].spa_port))
				return -1;
		} else if (!strcmp(a, "--esb-script")) {
			c->svcs[SVC_ESB].script = v;
		} else if (!strcmp(a, "--esb-run")) {
			c->svcs[SVC_ESB].run_dir = v;
		} else if (!strcmp(a, "--esb-pcap-port")) {
			if (parse_port(a, v, &c->svcs[SVC_ESB].pcap_port))
				return -1;
		} else if (!strcmp(a, "--esb-http-port")) {
			if (parse_port(a, v, &c->svcs[SVC_ESB].spa_port))
				return -1;
		} else if (!strcmp(a, "--esb-video-script")) {
			c->svcs[SVC_ESB_VIDEO].script = v;
		} else if (!strcmp(a, "--esb-video-run")) {
			c->svcs[SVC_ESB_VIDEO].run_dir = v;
		} else if (!strcmp(a, "--esb-video-port")) {
			if (parse_port(a, v, &c->svcs[SVC_ESB_VIDEO].spa_port))
				return -1;
		} else if (!strcmp(a, "--droneid-script")) {
			c->svcs[SVC_DRONEID].script = v;
		} else if (!strcmp(a, "--droneid-run")) {
			c->svcs[SVC_DRONEID].run_dir = v;
		} else if (!strcmp(a, "--droneid-port")) {
			if (parse_port(a, v, &c->svcs[SVC_DRONEID].spa_port))
				return -1;
		} else if (!strcmp(a, "--spectrum-script")) {
			c->svcs[SVC_SPECTRUM].script = v;
		} else if (!strcmp(a, "--spectrum-run")) {
			c->svcs[SVC_SPECTRUM].run_dir = v;
		} else if (!strcmp(a, "--spectrum-port")) {
			if (parse_port(a, v, &c->svcs[SVC_SPECTRUM].spa_port))
				return -1;
		} else if (!strcmp(a, "--radar-script")) {
			c->svcs[SVC_RADAR].script = v;
		} else if (!strcmp(a, "--radar-run")) {
			c->svcs[SVC_RADAR].run_dir = v;
		} else if (!strcmp(a, "--radar-port")) {
			if (parse_port(a, v, &c->svcs[SVC_RADAR].spa_port))
				return -1;
		} else if (!strcmp(a, "--sdr-script")) {
			c->svcs[SVC_SDR].script = v;
		} else if (!strcmp(a, "--sdr-run")) {
			c->svcs[SVC_SDR].run_dir = v;
		} else if (!strcmp(a, "--sdr-port")) {
			if (parse_port(a, v, &c->svcs[SVC_SDR].pcap_port))
				return -1;
		} else if (!strcmp(a, "--tx-script")) {
			c->svcs[SVC_TX].script = v;
		} else if (!strcmp(a, "--tx-run")) {
			c->svcs[SVC_TX].run_dir = v;
		} else if (!strcmp(a, "--tx-iq-port")) {
			if (parse_port(a, v, &c->svcs[SVC_TX].pcap_port))
				return -1;
		} else if (!strcmp(a, "--tx-ctl-port")) {
			if (parse_port(a, v, &c->svcs[SVC_TX].spa_port))
				return -1;
		} else {
			say("unknown option: %s", a);
			return -1;
		}
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct hub_server *h = calloc(1, sizeof(*h));

	if (!h)
		return 1;
	h->listener = -1;
	h->job.pid = -1;
	h->job.pipe_fd = -1;
	h->job.client_idx = -1;
	h->ota_probe.pid = -1;
	h->ota_probe.pipe_fd = -1;
	h->cfg = (struct hub_cfg){
		.listen = "10.77.0.1",
		.port = 80,
		.state_file = "/tmp/w1700k-state.json",
		.gps_script = "/usr/sbin/w1700k-gps",
		.efr32_script = "/usr/sbin/w1700k-efr32",
		.ota_script = "/usr/sbin/system-update",
		.ota_confirmed_file = "/run/w1700k-ota-confirmed",
		.durable_lock = "/run/durable.lock",
		.conf_dir = "/etc/w1700k",
		.overrides_script = "/usr/sbin/w1700k-overrides",
		.logs_dir = LOGS_DEFAULT_DIR,
		.thermal_etc_conf = THERMAL_ETC_CONF_DEFAULT,
		.thermal_run_conf = THERMAL_RUN_CONF_DEFAULT,
		.reset_bin = THERMAL_RESET_BIN_DEFAULT,
		.radio_dev = THERMAL_RADIO_DEV_DEFAULT,
		.led_etc_conf = "/etc/w1700k/led.conf",
		.led_run_mode = "/run/w1700k-led/mode",
		.led_hints_dir = "/run/w1700k-led-hints",
		.led_identify_file = "/run/w1700k-led/identify",
		.serial_file = "/proc/device-tree/chosen/w1700k,serial",
		.proc_mtd = "/proc/mtd",
		.mtd_dir = "/dev",
		.health_interval_ms = HEALTH_SAMPLE_MS,
		.ota_poll_idle_ms = OTA_POLL_IDLE_MS,
		.ota_poll_pending_ms = OTA_POLL_PENDING_MS,
		.svcs = {
			[SVC_SNIFFER] = {
				.id = "sniffer",
				.name = "Tri-Band 802.11 Wi-Fi Sniffer",
				.daemon = "w1700k-sniffd",
				.description = "Simultaneous tri-band capture: 2.4 GHz wideband IQ (ch 1-13, 802.11b/g/n 20 MHz 1SS, no hopping) + 5 GHz (UNII-1/2A/2C/3) & 6 GHz (15 PSC) HW MAC mgmt sweep (802.11a/n/ac/ax/be) over GPS-tagged PCAPng-over-IP",
				.script = "/usr/sbin/w1700k-sniffer",
				.run_dir = "/run/w1700k-sniffer",
				.spa_port = 0,
				.pcap_port = 57012,
			},
			[SVC_SIGWATCH] = {
				.id = "sigwatch",
				.name = "Counter-Surveillance (SigWatch)",
				.daemon = "w1700k-sigwatchd",
				.description = "Unified tri-band Wi-Fi + passive EFR32MG21 BLE detector (Flock/ALPR, Axon/LE, Ray-Ban Meta, AirTag/DULT, ASTM F3411 Drone Remote ID, skimmers, RF attacks) with decaying threat score & Live Scope SPA (companion to w1700k-sniffd)",
				.script = "/usr/sbin/w1700k-sigwatch",
				.run_dir = "/run/w1700k-sigwatch",
				.spa_port = 57018,
				.pcap_port = 0,
			},
			[SVC_GPSVIEW] = {
				.id = "gpsview",
				.name = "GNSS / GPS Viewer (WAAS & RTK)",
				.daemon = "w1700k-gpsd",
				.description = "Live AG3352 GNSS telemetry SPA (polar skyplot, C/N0, DOP/GST 1σ, weighted static survey, NMEA console). Defaults to WAAS/SBAS ON; live RTK RTCM3 MSM4/MSM7/Base stream on :57020 while running (auto-resets on stop) + clean NMEA mirror on 127.0.0.1:57021",
				.script = "/usr/sbin/w1700k-gpsview",
				.run_dir = "/run/w1700k-gpsview",
				.spa_port = 57019,
				.pcap_port = 57020,
			},
			[SVC_SPECTRUM] = {
				.id = "spectrum",
				.name = "Spectrum Analyzer (2.4 / 5 / 6 GHz)",
				.daemon = "w1700k-specd",
				.description = "Low-CPU multi-band ICAP0 snapshot spectrum analyzer & scrolling waterfall SPA (selectable 2.4 / 5 / 6 GHz bands, Wi-Fi channel guides, peak hold, occupancy %; ~0% CPU with no viewers)",
				.script = "/usr/sbin/w1700k-spectrum",
				.run_dir = "/run/w1700k-spectrum",
				.spa_port = 57022,
				.pcap_port = 0,
			},
			[SVC_RADAR] = {
				.id = "radar",
				.name = "Wi-Fi Micro-Doppler Radar",
				.daemon = "w1700k-radard",
				.description = "Passive 2.4 / 5 / 6 GHz dual-RX OFDM CSI micro-Doppler, motion & respiration sensing SPA (direct irregular-time DFT, beacon/data isolation, signed radial velocity)",
				.script = "/usr/sbin/w1700k-radar",
				.run_dir = "/run/w1700k-radar",
				.spa_port = 57023,
				.pcap_port = 0,
			},
			[SVC_ELRS] = {
				.id = "elrs",
				.name = "ExpressLRS 2.4 GHz",
				.daemon = "w1700k-elrsd",
				.description = "Passive LoRa & FLRC FHSS tracker, CRSF/MAVLink telemetry",
				.script = "/usr/sbin/w1700k-elrs",
				.run_dir = "/run/w1700k-elrs",
				.spa_port = 57013,
				.pcap_port = 0,
			},
			[SVC_ESB] = {
				.id = "esb",
				.name = "nRF24 / ESB / XN297",
				.daemon = "w1700k-esbd",
				.description = "126-channel 2.4 GHz GFSK Enhanced ShockBurst & XN297 sniffer",
				.script = "/usr/sbin/w1700k-esb",
				.run_dir = "/run/w1700k-esb",
				.spa_port = 57015,
				.pcap_port = 57014,
			},
			[SVC_ESB_VIDEO] = {
				.id = "esb-video",
				.name = "ESB Video Monitor",
				.daemon = "w1700k-esb-videod",
				.description = "Live 2.4 GHz nRF24/ESB 4:2:0 JPEG video decoder & FHSS monitor (optional companion to w1700k-esbd)",
				.script = "/usr/sbin/w1700k-esb-video",
				.run_dir = "/run/w1700k-esb-video",
				.spa_port = 57017,
				.pcap_port = 0,
			},
			[SVC_DRONEID] = {
				.id = "droneid",
				.name = "DJI OcuSync DroneID",
				.daemon = "w1700k-droneidd",
				.description = "Passive OcuSync OFDM/Turbo RemoteID telemetry & RF classifier",
				.script = "/usr/sbin/w1700k-droneid",
				.run_dir = "/run/w1700k-droneid",
				.spa_port = 57016,
				.pcap_port = 0,
			},
			[SVC_SDR] = {
				.id = "sdr",
				.name = "Wideband SDR IQ Stream",
				.daemon = "w1700k-sdrd",
				.description = "Raw 2.4 / 5 / 6 GHz wideband UDP IQ export (40–320 Msps) for w1700k-stream, w1700k-spectrum, sdr-recv & SoapySDR",
				.script = "/usr/sbin/w1700k-sdr",
				.run_dir = "/run/w1700k-sdr",
				.spa_port = 0,
				.pcap_port = 7700,
			},
			[SVC_TX] = {
				.id = "tx",
				.name = "Full-Duplex 3-Band TX SDR",
				.daemon = "w1700k-txd",
				.description = "Arbitrary-IQ 2.4 / 5 / 6 GHz TX server (TCP/UDP :7701 IQ, TCP :7702 JSON) for GNU Radio & SoapySDR; defaults strictly to on-die loopback (ePA OFF)",
				.script = "/usr/sbin/w1700k-tx",
				.run_dir = "/run/w1700k-tx",
				.spa_port = 7702,
				.pcap_port = 7701,
			},
		},
	};

	health_paths_defaults(&h->cfg.health);
	const char *env_confirmed = getenv("W1700K_OTA_CONFIRMED");
	const char *env_ident = getenv("W1700K_LED_IDENTIFY_FILE");
	const char *env_serial = getenv("W1700K_SERIAL_FILE");
	const char *env_proc_mtd = getenv("W1700K_PROC_MTD");
	const char *env_mtd_dir = getenv("W1700K_MTD_DIR");

	if (env_confirmed && env_confirmed[0])
		h->cfg.ota_confirmed_file = env_confirmed;
	if (env_ident && env_ident[0])
		h->cfg.led_identify_file = env_ident;
	if (env_serial && env_serial[0])
		h->cfg.serial_file = env_serial;
	if (env_proc_mtd && env_proc_mtd[0])
		h->cfg.proc_mtd = env_proc_mtd;
	if (env_mtd_dir && env_mtd_dir[0])
		h->cfg.mtd_dir = env_mtd_dir;
	if (parse_args(argc, argv, &h->cfg)) {
		free(h);
		return usage();
	}

	h->addr.sin_family = AF_INET;
	h->addr.sin_port = htons((uint16_t)h->cfg.port);
	if (inet_pton(AF_INET, h->cfg.listen, &h->addr.sin_addr) != 1) {
		free(h);
		return usage();
	}
	h->bound_port = h->cfg.port;
	for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
		h->clients[i].fd = -1;
		h->clients[i].up_fd = -1;
	}
	h->radio_buf = malloc(16384);
	h->svc_buf = malloc(SVC_JSON_MAX);
	h->resp_buf = malloc(RESP_BUF_MAX);
	if (!h->radio_buf || !h->svc_buf || !h->resp_buf) {
		free(h->radio_buf);
		free(h->svc_buf);
		free(h->resp_buf);
		free(h);
		return 1;
	}

	struct sigaction sa = { .sa_handler = on_signal };

	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	listen_on(h);
	if (h->listener < 0)
		write_hub_status(h);

	uint64_t last_bind_ms = now_ms();

	thermal_init(&h->thermal);
	thermal_load_conf(&h->thermal, h->cfg.thermal_etc_conf, h->cfg.thermal_run_conf);
	led_load_mode(h);
	load_unit_serial(h);
	cpu_meter_sample(&h->cpu, last_bind_ms);
	health_sample(&h->cfg.health, &h->health, last_bind_ms);
	thermal_step_fan(&h->thermal, h->cfg.health.hwmon_dir, h->health.have_temp, h->health.temp_c);
	led_emit_hub_hint(h);
	thermal_eco_tick(&h->thermal, any_radio_service_active(h), h->job.active,
			 h->cfg.state_file, h->cfg.reset_bin, h->cfg.radio_dev, last_bind_ms);
	ota_probe_tick(h, last_bind_ms);

	while (!stopping) {
		struct pollfd fds[HTTP_CLIENTS_MAX * 2 + 3];
		int n = 0;
		uint64_t now = now_ms();

		cpu_meter_tick(&h->cpu, now);
		health_tick(h, now);
		ota_probe_tick(h, now);

		if (h->listener < 0 && now - last_bind_ms >= REBIND_MS) {
			listen_on(h);
			last_bind_ms = now;
		}
		if (h->job.active)
			job_step(h, now);
		if (h->listener >= 0)
			fds[n++] = (struct pollfd){ .fd = h->listener, .events = POLLIN };
		if (h->job.active && h->job.pipe_fd >= 0)
			fds[n++] = (struct pollfd){ .fd = h->job.pipe_fd, .events = POLLIN };
		if (h->ota_probe.active && h->ota_probe.pipe_fd >= 0)
			fds[n++] = (struct pollfd){ .fd = h->ota_probe.pipe_fd, .events = POLLIN };
		for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
			struct http_client *c = &h->clients[i];

			if (c->fd < 0)
				continue;
			short cli_ev = 0, up_ev = 0;

			step_client(h, i, now, &cli_ev, &up_ev);
			if (c->fd >= 0 && cli_ev)
				fds[n++] = (struct pollfd){ .fd = c->fd, .events = cli_ev };
			if (c->fd >= 0 && c->up_fd >= 0 && up_ev)
				fds[n++] = (struct pollfd){ .fd = c->up_fd, .events = up_ev };
		}
		poll(fds, (nfds_t)n, TICK_MS);
		if (h->listener >= 0)
			accept_clients(h);
	}

	job_abort(h);
	ota_probe_abort(h);
	led_clear_hub_hint(h);
	thermal_shutdown(&h->thermal, h->cfg.health.hwmon_dir);
	for (int i = 0; i < HTTP_CLIENTS_MAX; i++)
		if (h->clients[i].fd >= 0)
			close_client(h, i);
	if (h->listener >= 0)
		close(h->listener);
	if (h->cfg.status_file)
		unlink(h->cfg.status_file);
	if (h->cfg.port_file)
		unlink(h->cfg.port_file);
	free(h->radio_buf);
	free(h->svc_buf);
	free(h->resp_buf);
	free(h);
	return 0;
}
