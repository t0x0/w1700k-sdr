// SPDX-License-Identifier: MIT
/*
 * w1700k-esbd [--device DEV] [--listen ADDRESS] [--port N] [--http-port N]
 *             [--rate 40|80|160] [--lo HZ] [--filter MHZ] [--channels LIST]
 *             [--rates 2M,1M,250K|all] [--gain auto|agc|LNA,LPF] [--workers N]
 *             [--payloads] [--xn297] [--xn297-crc-init HEX] [--xn297-xorout HEX]
 *             [--legacy] [--crc8] [--no-preamble-check] [--noise-dbm DBM|none]
 *             [--cal DB] [--open-db DB] [--max-burst-us US] [--drop-ms MS]
 *             [--pump-cpu N] [--gps PORT] [--gps-baud N] [--set-clock]
 *             [--load COMMAND] [--eeprom FILE] [--status FILE] [--state FILE]
 * w1700k-esbd --replay FILE [--ci16|--cf32] [--write FILE] [--write-json FILE]
 *             [--serve-clients N] [--gps FILE] [--gain-steps S:DB[,S:DB]...]
 * w1700k-esbd --gps-only --gps PORT [--gps-baud N] [--set-clock]
 *
 * Standalone wideband 2.4 GHz nRF24 / Enhanced ShockBurst / Si24R1 / XN297 sniffer.
 * Captures 126 channels (2400..2525 MHz) at 160 Msps (LO = 2462.5 MHz), serves
 * PCAP-over-IP (DLT_USER0 = 147) on TCP port 57014 and HTTP/1.1 + SSE JSON + SPA
 * on TCP port 57015.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "esb.h"
#include "hw/mt7996/probe_page.h"
#include "radio.h"
#include "radio/radio_cmd.h"
#include "server.h"
#include "w1700k_sdr.h"

#define PCAP_RING_BYTES (4u << 20)
#define HTTP_RING_BYTES (4u << 20)
#define GAIN_AUTO 0
#define GAIN_AGC 1
#define GAIN_FIXED 2
#define GPS_AGAIN_S 2
#define GPS_SILENT_NS 5000000000ull
#define GPS_FRESH_NS 250000000ull

enum replay_fmt {
	FMT_RAW14 = 0,
	FMT_CI16 = 1,
	FMT_CF32 = 2
};

struct options {
	const char *device, *replay, *write_path, *write_json_path, *listen, *pcap_unix, *load, *eeprom;
	const char *status, *state, *gps, *gain_steps;
	int pcap_port, http_port;
	enum replay_fmt fmt;
	enum esb_band_mode band_mode;
	int band_mode_set, lo_set, filter_set, adaptive_filter, sweep_dwell_ms;
	int gain_mode, lna, lpf, pump_cpu, filter_mhz, serve_clients, drop_given;
	int dual_rx_set, follow_set;
	int set_clock, gps_only, cold;
	long gps_baud;
	struct esb_pipe_cfg pipe;
};

struct locator {
	const struct options *o;
	pthread_t thread;
	int started;
	atomic_int quit;
	int fresh;
	uint64_t read_ns;
	struct gps_clock clock;
	pthread_mutex_t lock;
	struct esb_pipe *p;
	int open, err, ended;
	struct gps_stats stats;
	int have_fix, clock_err;
	struct gps_fix fix;
	uint64_t fix_ns, heard_ns;
	uint64_t clock_sets;
};

struct sink {
	struct server *pcap_srv;
	struct esb_http *http;
	FILE *file;
	const char *file_path;
	int file_err;
	pthread_mutex_t lock;
	_Atomic uint64_t pcap_records, events;
};

struct device {
	int fd;
	void *map;
	size_t map_len;
	struct esb_ring_view view;
	pthread_t pump;
	struct w1700k_sdr_stream_rx rx;
	int rc, err, cpu;
	atomic_int done;
};

struct focus_saved_rf {
	int valid;
	enum esb_band_mode band_mode;
	double lo_hz;
	int filter_mhz;
	int rate_msps;
	int adaptive_filter;
	float open_db;
};

struct app_ctx {
	struct options *o;
	struct sink *sink;
	struct device *dev;
	pthread_mutex_t lock;
	struct esb_pipe *pipe;
	struct esb_band_ctrl band;
	struct esb_gain_ctrl gain;
	struct esb_focus_target focus;
	struct esb_focus_plan focus_plan;
	struct esb_focus_watchdog focus_wd;
	struct focus_saved_rf focus_saved;
	int focus_timeout_ms;
	int per_chain_gain;
	char state[32];
	char error[256];
	int rung;
	uint64_t oob_clips_total;
	int pending_gain_change;
	int req_gain_mode, req_lna, req_lpf;
	int pending_filter;
	int req_filter_mhz;
	int pending_trim31;
	int req_trim31;
	int pending_lo;
	double req_lo_hz;
	int req_ch_min, req_ch_max, req_ch_strict;
	int pending_rate;
	int req_rate_msps;
	int pending_open_db;
	float req_open_db;
};

static volatile sig_atomic_t stopping;
static struct locator locator = { .lock = PTHREAD_MUTEX_INITIALIZER };

static void on_signal(int sig)
{
	if (sig != SIGUSR1)
		stopping = 1;
}

static uint64_t wall_ns(void)
{
	struct timespec t;

	clock_gettime(CLOCK_REALTIME, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

static uint64_t mono_ns(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-esbd: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static void file_failed_locked(struct sink *k, int err)
{
	if (!k->file)
		return;
	k->file_err = err ? err : EIO;
	say("%s: %s; output file closed", k->file_path ? k->file_path : "write", strerror(k->file_err));
	fclose(k->file);
	k->file = NULL;
}

static int file_close(struct sink *k)
{
	int err = 0;

	pthread_mutex_lock(&k->lock);
	if (k->file) {
		if (fflush(k->file) == EOF || ferror(k->file))
			err = errno ? errno : EIO;
		if (fclose(k->file) != 0 && !err)
			err = errno ? errno : EIO;
		k->file = NULL;
		if (err && !k->file_err) {
			k->file_err = err;
			say("%s: %s", k->file_path ? k->file_path : "write", strerror(err));
		}
	}
	err = k->file_err;
	pthread_mutex_unlock(&k->lock);
	return err ? -1 : 0;
}

static void emit_pcap(void *ctx, const uint8_t *rec, size_t len)
{
	struct sink *k = ctx;

	if (!len)
		return;
	atomic_fetch_add(&k->pcap_records, 1);
	if (k->pcap_srv)
		server_emit(k->pcap_srv, rec, len);
	pthread_mutex_lock(&k->lock);
	if (k->file) {
		if (fwrite(rec, 1, len, k->file) != len)
			file_failed_locked(k, errno);
	}
	pthread_mutex_unlock(&k->lock);
}

static void emit_event(void *ctx, const char *json, size_t len)
{
	struct sink *k = ctx;

	if (!len)
		return;
	atomic_fetch_add(&k->events, 1);
	if (k->http)
		esb_http_emit(k->http, json, len);
}

static void set_error(struct app_ctx *app, const char *fmt, ...)
{
	va_list ap;

	pthread_mutex_lock(&app->lock);
	va_start(ap, fmt);
	vsnprintf(app->error, sizeof(app->error), fmt, ap);
	va_end(ap);
	pthread_mutex_unlock(&app->lock);
}

/* ---- CLI parsing ------------------------------------------------------------------------------ */

static int usage(void)
{
	fprintf(stderr,
		"usage: w1700k-esbd [--device DEV] [--listen ADDRESS] [--port N] [--http-port N]\n"
		"       [--rate 40|80|160] [--band-mode wide|ism|oob|sweep160] [--sweep-dwell-ms MS]\n"
		"       [--lo HZ] [--filter 20|40|80|160|320] [--adaptive-filter|--no-adaptive-filter]\n"
		"       [--channels LIST] [--rates 2M,1M,250K|all] [--gain auto|agc|LNA,LPF] [--workers N]\n"
		"       [--dual-rx|--single-rx] [--follow|--no-follow]\n"
		"       [--payloads|--no-payloads] [--xn297] [--xn297-crc-init HEX] [--xn297-xorout HEX]\n"
		"       [--legacy] [--crc8] [--no-preamble-check]\n"
		"       [--noise-dbm DBM|none] [--cal DB] [--open-db DB] [--max-burst-us US] [--drop-ms MS]\n"
		"       [--pump-cpu N] [--gps PORT] [--gps-baud N] [--set-clock] [--cold]\n"
		"       [--load COMMAND] [--eeprom FILE] [--status FILE] [--state FILE]\n"
		"       w1700k-esbd --replay FILE [--ci16|--cf32] [--write FILE] [--write-json FILE]\n"
		"       [--serve-clients N] [--gps FILE] [--gain-steps S:DB[,S:DB]...]\n"
		"       w1700k-esbd --gps-only --gps PORT [--gps-baud N] [--set-clock]\n");
	return 2;
}

static int parse_double(const char *opt, const char *v, double lo, double hi, double *out)
{
	char *end;
	double x;

	errno = 0;
	x = strtod(v, &end);
	if (end == v || *end != '\0' || errno == ERANGE || !isfinite(x) || x < lo || x > hi) {
		say("%s: expected a number in [%.6g, %.6g]", opt, lo, hi);
		return -1;
	}
	*out = x;
	return 0;
}

static int parse_long(const char *opt, const char *v, long lo, long hi, long *out)
{
	char *end;
	long x;

	errno = 0;
	x = strtol(v, &end, 10);
	if (end == v || *end != '\0' || errno == ERANGE || x < lo || x > hi) {
		say("%s: expected an integer in [%ld, %ld]", opt, lo, hi);
		return -1;
	}
	*out = x;
	return 0;
}

static int parse_hex16(const char *opt, const char *v, uint16_t *out)
{
	char *end;
	unsigned long x;

	errno = 0;
	x = strtoul(v, &end, 16);
	if (end == v || *end != '\0' || errno == ERANGE || x > 0xfffful) {
		say("%s: expected a 16-bit hex value (0x0000..0xffff)", opt);
		return -1;
	}
	*out = (uint16_t)x;
	return 0;
}

static int parse_gain_pair(const char *v, int *lna, int *lpf)
{
	int a = -1, b = -1, used = 0;

	if (sscanf(v, "%d,%d%n", &a, &b, &used) != 2 || v[used] != '\0')
		return -1;
	if (a < 0 || a > 4 || b < 0 || b > 9)
		return -1;
	*lna = a;
	*lpf = b;
	return 0;
}

static int valid_filter_mhz(long f)
{
	return f == 20 || f == 40 || f == 80 || f == 160 || f == 320;
}

static int parse_channels(const char *spec, uint8_t mask[16])
{
	memset(mask, 0, 16);
	if (!strcmp(spec, "all"))
		return 0;
	const char *p = spec;

	while (*p) {
		char *end;
		long a = strtol(p, &end, 10), b = a;

		if (end == p || a < 0 || a >= ESB_NCHAN)
			return -1;
		p = end;
		if (*p == '-') {
			p++;
			b = strtol(p, &end, 10);
			if (end == p || b < a || b >= ESB_NCHAN)
				return -1;
			p = end;
		}
		for (long c = a; c <= b; c++)
			mask[c >> 3] |= (uint8_t)(1u << (c & 7));
		if (*p == ',') {
			if (!p[1])
				return -1;
			p++;
		} else if (*p) {
			return -1;
		}
	}
	return 0;
}

static int parse_rates(const char *spec, unsigned int *mask_out)
{
	unsigned int m = 0;

	if (!strcasecmp(spec, "all")) {
		*mask_out = ESB_RATE_MASK_ALL;
		return 0;
	}
	const char *p = spec;

	while (*p) {
		const char *comma = strchr(p, ',');
		size_t len = comma ? (size_t)(comma - p) : strlen(p);

		if (len == 0)
			return -1;
		if ((len == 2 && !strncasecmp(p, "2M", 2)) || (len == 4 && !strncasecmp(p, "2000", 4)))
			m |= ESB_RATE_MASK_2M;
		else if ((len == 2 && !strncasecmp(p, "1M", 2)) || (len == 4 && !strncasecmp(p, "1000", 4)))
			m |= ESB_RATE_MASK_1M;
		else if ((len == 4 && !strncasecmp(p, "250K", 4)) || (len == 3 && !strncasecmp(p, "250", 3)))
			m |= ESB_RATE_MASK_250K;
		else
			return -1;
		if (!comma)
			break;
		if (!comma[1])
			return -1;
		p = comma + 1;
	}
	if (!m)
		return -1;
	*mask_out = m;
	return 0;
}

static int parse(int argc, char **argv, struct options *o)
{
	for (int i = 1; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
		long lv;
		double dv;
		uint16_t hv;

		if (!strcmp(a, "--ci16")) {
			o->fmt = FMT_CI16;
		} else if (!strcmp(a, "--cf32")) {
			o->fmt = FMT_CF32;
		} else if (!strcmp(a, "--dual-rx")) {
			o->pipe.dual_rx = 1;
			o->dual_rx_set = 1;
		} else if (!strcmp(a, "--single-rx")) {
			o->pipe.dual_rx = 0;
			o->dual_rx_set = 1;
		} else if (!strcmp(a, "--follow")) {
			o->pipe.follow = 1;
			o->follow_set = 1;
		} else if (!strcmp(a, "--no-follow")) {
			o->pipe.follow = 0;
			o->follow_set = 1;
		} else if (!strcmp(a, "--adaptive-filter")) {
			o->adaptive_filter = 1;
		} else if (!strcmp(a, "--no-adaptive-filter")) {
			o->adaptive_filter = 0;
		} else if (!strcmp(a, "--payloads")) {
			o->pipe.include_payload = 1;
		} else if (!strcmp(a, "--no-payloads")) {
			o->pipe.include_payload = 0;
		} else if (!strcmp(a, "--xn297")) {
			o->pipe.scan.try_xn297 = 1;
		} else if (!strcmp(a, "--legacy")) {
			o->pipe.scan.try_legacy = 1;
		} else if (!strcmp(a, "--crc8")) {
			o->pipe.scan.crc8 = 1;
		} else if (!strcmp(a, "--cold")) {
			o->cold = 1;
		} else if (!strcmp(a, "--no-preamble-check")) {
			o->pipe.scan.require_preamble = 0;
		} else if (!strcmp(a, "--verbose")) {
			o->pipe.verbose = 1;
		} else if (!strcmp(a, "--set-clock")) {
			o->set_clock = 1;
		} else if (!strcmp(a, "--gps-only")) {
			o->gps_only = 1;
		} else if (!v) {
			return -1;
		} else if (!strcmp(a, "--device")) {
			o->device = v, i++;
		} else if (!strcmp(a, "--replay")) {
			o->replay = v, i++;
		} else if (!strcmp(a, "--write")) {
			o->write_path = v, i++;
		} else if (!strcmp(a, "--write-json")) {
			o->write_json_path = v, i++;
		} else if (!strcmp(a, "--listen")) {
			struct in_addr addr;

			if (inet_pton(AF_INET, v, &addr) != 1) {
				say("--listen: invalid IPv4 address '%s'", v);
				return -1;
			}
			o->listen = v, i++;
		} else if (!strcmp(a, "--port") || !strcmp(a, "--pcap-port")) {
			if (parse_long(a, v, 0, 65535, &lv))
				return -1;
			o->pcap_port = (int)lv, i++;
		} else if (!strcmp(a, "--pcap-unix")) {
			if (!v[0] || strlen(v) >= 108) {
				say("--pcap-unix: invalid socket path");
				return -1;
			}
			o->pcap_unix = v, i++;
		} else if (!strcmp(a, "--http-port")) {
			if (parse_long(a, v, 0, 65535, &lv))
				return -1;
			o->http_port = (int)lv, i++;
		} else if (!strcmp(a, "--serve-clients")) {
			if (parse_long(a, v, 0, 32, &lv))
				return -1;
			o->serve_clients = (int)lv, i++;
		} else if (!strcmp(a, "--channels")) {
			if (parse_channels(v, o->pipe.chan_mask)) {
				say("--channels: invalid channel list (expected 0..125, ranges or 'all')");
				return -1;
			}
			i++;
		} else if (!strcmp(a, "--rates")) {
			if (parse_rates(v, &o->pipe.rate_mask)) {
				say("--rates: expected comma-separated subset of 2M,1M,250K or all");
				return -1;
			}
			i++;
		} else if (!strcmp(a, "--xn297-crc-init")) {
			if (parse_hex16(a, v, &hv))
				return -1;
			o->pipe.scan.xn297_crc_init = hv;
			o->pipe.scan.try_xn297 = 1;
			i++;
		} else if (!strcmp(a, "--xn297-xorout")) {
			if (parse_hex16(a, v, &hv))
				return -1;
			o->pipe.scan.xn297_crc_xorout = hv;
			o->pipe.scan.try_xn297 = 1;
			i++;
		} else if (!strcmp(a, "--gain-steps")) {
			o->gain_steps = v, i++;
		} else if (!strcmp(a, "--gps")) {
			o->gps = v, i++;
		} else if (!strcmp(a, "--gps-baud")) {
			if (parse_long(a, v, 115200, 921600, &lv))
				return -1;
			o->gps_baud = lv, i++;
		} else if (!strcmp(a, "--rate")) {
			if (parse_double(a, v, 40.0, 160.0, &dv))
				return -1;
			o->pipe.fs = dv * 1e6, i++;
		} else if (!strcmp(a, "--band-mode")) {
			if (esb_band_mode_parse(v, &o->band_mode)) {
				say("--band-mode: wide, ism, oob or sweep160");
				return -1;
			}
			o->band_mode_set = 1;
			i++;
		} else if (!strcmp(a, "--sweep-dwell-ms")) {
			if (parse_long(a, v, ESB_SWEEP_DWELL_MIN_MS, ESB_SWEEP_DWELL_MAX_MS, &lv))
				return -1;
			o->sweep_dwell_ms = (int)lv, i++;
		} else if (!strcmp(a, "--lo")) {
			if (parse_double(a, v, 2.08e9, 2.74e9, &dv))
				return -1;
			o->pipe.lo_hz = dv, o->lo_set = 1, i++;
		} else if (!strcmp(a, "--filter")) {
			if (parse_long(a, v, 20, 320, &lv) || !valid_filter_mhz(lv)) {
				say("--filter: 20, 40, 80, 160 or 320 (MHz)");
				return -1;
			}
			o->filter_mhz = (int)lv, o->filter_set = 1, i++;
		} else if (!strcmp(a, "--gain")) {
			if (!strcmp(v, "auto"))
				o->gain_mode = GAIN_AUTO;
			else if (!strcmp(v, "agc"))
				o->gain_mode = GAIN_AGC;
			else if (parse_gain_pair(v, &o->lna, &o->lpf) == 0)
				o->gain_mode = GAIN_FIXED;
			else {
				say("--gain: auto, agc, or LNA,LPF (0..4,0..9)");
				return -1;
			}
			i++;
		} else if (!strcmp(a, "--workers")) {
			if (parse_long(a, v, 1, 8, &lv))
				return -1;
			o->pipe.workers = (int)lv, i++;
		} else if (!strcmp(a, "--cal")) {
			if (parse_double(a, v, -300.0, 300.0, &dv))
				return -1;
			o->pipe.have_cal = 1, o->pipe.cal_db = (float)dv, i++;
		} else if (!strcmp(a, "--noise-dbm")) {
			if (!strcmp(v, "none")) {
				o->pipe.have_noise = 0;
			} else {
				if (parse_double(a, v, -120.0, -60.0, &dv))
					return -1;
				o->pipe.have_noise = 1;
				o->pipe.noise_dbm = (float)dv;
			}
			i++;
		} else if (!strcmp(a, "--open-db")) {
			if (parse_double(a, v, 1.0, 40.0, &dv))
				return -1;
			o->pipe.open_db = (float)dv, i++;
		} else if (!strcmp(a, "--max-burst-us")) {
			if (parse_double(a, v, 50.0, 5000.0, &dv))
				return -1;
			o->pipe.max_burst_us = dv, i++;
		} else if (!strcmp(a, "--drop-ms")) {
			if (parse_double(a, v, 0.0, 1e6, &dv))
				return -1;
			o->pipe.drop_s = dv / 1e3, o->drop_given = 1, i++;
		} else if (!strcmp(a, "--pump-cpu")) {
			if (parse_long(a, v, 0, CPU_SETSIZE - 1, &lv))
				return -1;
			o->pump_cpu = (int)lv, i++;
		} else if (!strcmp(a, "--load")) {
			o->load = v, i++;
		} else if (!strcmp(a, "--eeprom")) {
			o->eeprom = v, i++;
		} else if (!strcmp(a, "--status")) {
			o->status = v, i++;
		} else if (!strcmp(a, "--state")) {
			o->state = v, i++;
		} else {
			say("unknown option: %s", a);
			return -1;
		}
	}
	if (!o->band_mode_set) {
		const char *env_bm = getenv("ESB_BAND_MODE");

		if (env_bm && *env_bm) {
			if (esb_band_mode_parse(env_bm, &o->band_mode)) {
				say("ESB_BAND_MODE: wide, ism, oob or sweep160");
				return -1;
			}
			o->band_mode_set = 1;
		}
	}
	{
		struct esb_band_profile prof;

		esb_band_profile_for(o->band_mode, 0, &prof);
		if (!o->lo_set)
			o->pipe.lo_hz = prof.lo_hz;
		if (!o->filter_set)
			o->filter_mhz = prof.filter_mhz;
		o->pipe.band_ch_min = prof.ch_min;
		o->pipe.band_ch_max = prof.ch_max;
		o->pipe.band_ch_strict = prof.ch_strict;
	}
	if (o->pipe.fs != 40e6 && o->pipe.fs != 80e6 && o->pipe.fs != 160e6) {
		say("--rate: 40, 80 or 160 (Msps)");
		return -1;
	}
	if (o->pipe.lo_hz < 2.08e9 || o->pipe.lo_hz > 2.74e9 || fabs(remainder(o->pipe.lo_hz, 100e3)) > 1.0) {
		say("--lo: 2080 to 2740 MHz, a multiple of 100 kHz");
		return -1;
	}
	if (o->gps_baud != 115200 && o->gps_baud != 230400 && o->gps_baud != 460800 && o->gps_baud != 921600) {
		say("--gps-baud: 115200, 230400, 460800 or 921600");
		return -1;
	}
	if (!o->replay && o->gain_steps) {
		say("--gain-steps is only valid with --replay");
		return -1;
	}
	if (!o->replay && o->pipe.have_cal && o->gain_mode == GAIN_AGC) {
		say("--cal cannot be combined with --gain agc on a live radio");
		return -1;
	}
	if (o->pcap_port > 0 && o->http_port > 0 && o->pcap_port == o->http_port) {
		say("--port and --http-port must differ");
		return -1;
	}
	if (!o->dual_rx_set)
		o->pipe.dual_rx = o->replay ? 0 : 1;
	if (!o->follow_set)
		o->pipe.follow = o->replay ? 0 : 1;
	return 0;
}

/* ---- GPS locator thread (reuses sniffer/src/gps.c) -------------------------------------------- */

static void on_fix(void *ctx, const struct gps_fix *fix)
{
	struct locator *l = ctx;
	int set = 0;

	pthread_mutex_lock(&l->lock);
	l->fix = *fix;
	l->have_fix = 1;
	l->fix_ns = l->read_ns;
	pthread_mutex_unlock(&l->lock);
	if (!l->fresh)
		return;
	if (l->o->set_clock && fix->utc_ns) {
		const uint64_t now = fix->utc_ns + (mono_ns() - l->read_ns);
		const int64_t off = (int64_t)(now - wall_ns());

		if (gps_clock_off(&l->clock, off)) {
			const struct timespec t = { .tv_sec = (time_t)(now / 1000000000ull),
						    .tv_nsec = (long)(now % 1000000000ull) };
			const int err = clock_settime(CLOCK_REALTIME, &t) ? errno : 0;

			pthread_mutex_lock(&l->lock);
			l->clock_err = err;
			l->clock_sets += !err;
			pthread_mutex_unlock(&l->lock);
		}
	}
	pthread_mutex_lock(&l->lock);
	if (l->p)
		set = esb_pipe_fix(l->p, esb_pipe_newest(l->p), fix);
	pthread_mutex_unlock(&l->lock);
	if (set)
		say("the stream's clock was set by the GPS receiver");
}

static void *locator_main(void *arg)
{
	struct locator *l = arg;
	struct gps *g = gps_new(on_fix, l);
	sigset_t set;
	char buf[4096];

	sigfillset(&set);
	pthread_sigmask(SIG_SETMASK, &set, NULL);
	while (g && !atomic_load(&l->quit)) {
		int fd = gps_open(l->o->gps, l->o->gps_baud), err = fd < 0 ? errno : 0;
		struct pollfd p = { .fd = fd, .events = POLLIN };

		pthread_mutex_lock(&l->lock);
		l->open = fd >= 0;
		l->err = err;
		l->ended = 0;
		pthread_mutex_unlock(&l->lock);
		for (uint64_t empty = 0; fd >= 0 && !atomic_load(&l->quit);) {
			struct gps_stats st;
			ssize_t n;

			if (!poll(&p, 1, 0)) {
				empty = mono_ns();
				if (poll(&p, 1, 200) <= 0)
					continue;
			}
			n = read(fd, buf, sizeof(buf));
			if (n < 0 && (errno == EAGAIN || errno == EINTR))
				continue;
			if (n <= 0)
				break;
			l->read_ns = mono_ns();
			l->fresh = empty && l->read_ns - empty <= GPS_FRESH_NS;
			empty = n < (ssize_t)sizeof(buf) ? l->read_ns : 0;
			gps_feed(g, buf, (size_t)n);
			gps_stats(g, &st);
			pthread_mutex_lock(&l->lock);
			if (st.sentences != l->stats.sentences)
				l->heard_ns = l->read_ns;
			l->stats = st;
			pthread_mutex_unlock(&l->lock);
		}
		if (fd >= 0) {
			close(fd);
			pthread_mutex_lock(&l->lock);
			l->open = 0;
			l->ended = 1;
			pthread_mutex_unlock(&l->lock);
		}
		for (int i = 0; i < GPS_AGAIN_S * 10 && !atomic_load(&l->quit); i++)
			usleep(100000);
	}
	gps_free(g);
	return NULL;
}

static void locator_stream(struct esb_pipe *p)
{
	pthread_mutex_lock(&locator.lock);
	locator.p = p;
	pthread_mutex_unlock(&locator.lock);
}

static int locator_report(char *text, size_t size)
{
	struct locator *l = &locator;
	const uint64_t now = mono_ns();
	const char *state;
	char error[96] = "";
	struct esb_sb sb;

	esb_sb_init(&sb, text, size);
	pthread_mutex_lock(&l->lock);
	if (!l->started) {
		state = "off";
	} else if (!l->open) {
		state = l->err == EBUSY ? "busy" : "absent";
		snprintf(error, sizeof(error), "%s", l->err ? strerror(l->err) : (l->ended ? "port closed" : ""));
	} else if (!l->heard_ns || now - l->heard_ns > GPS_SILENT_NS) {
		state = "silent";
	} else if (l->have_fix && now - l->fix_ns <= (uint64_t)(ESB_FIX_KEEPS_S * 1e9)) {
		state = "fix";
	} else {
		state = "searching";
	}
	esb_sb_printf(&sb, "{\"receiver\":\"%s\",\"why\":", state);
	esb_sb_put_json_str(&sb, error);
	esb_sb_printf(&sb,
		      ",\"dimensions\":%d,\"satellites\":%d,"
		      "\"fix_age_s\":%.1f,\"sentences\":%llu,\"fixes\":%llu}",
		      !strcmp(state, "fix") ? l->fix.dims : 0,
		      !strcmp(state, "fix") ? l->fix.satellites : 0,
		      l->have_fix ? (double)(now - l->fix_ns) / 1e9 : -1.0,
		      (unsigned long long)l->stats.sentences, (unsigned long long)l->stats.fixes);
	pthread_mutex_unlock(&l->lock);
	return (int)sb.len;
}

/* ---- status / devices JSON & HTTP /api/control ------------------------------------------------ */

static int build_devices_json(struct app_ctx *app, char *buf, size_t cap)
{
	char *arr = malloc(65536);
	struct esb_pipe_stats st = { 0 };
	struct esb_sb sb;

	if (!arr)
		return 0;
	strcpy(arr, "[]");
	pthread_mutex_lock(&app->lock);
	if (app->pipe) {
		esb_pipe_stats(app->pipe, &st);
		esb_pipe_devices_json(app->pipe, arr, 65536);
	}
	pthread_mutex_unlock(&app->lock);

	esb_sb_init(&sb, buf, cap);
	esb_sb_printf(&sb, "{\"confirmed\":%d,\"total\":%d,\"devices\":%s}\n",
		      st.devices_confirmed, st.devices_total, arr);
	free(arr);
	return (int)sb.len;
}

static void sb_append_focus_json(struct esb_sb *sb, const struct esb_focus_target *ft,
				 const struct esb_focus_plan *fp, const struct esb_pipe_stats *st,
				 int timeout_ms, double cur_lo_hz, int cur_filter_mhz, int cur_rate_msps)
{
	char addr_hex[16] = "";

	if (ft->active)
		esb_focus_format_addr(ft->addr, ft->addr_len, addr_hex, sizeof(addr_hex));
	esb_sb_puts(sb, "\"focus\":{\"active\":");
	esb_sb_puts(sb, ft->active ? "true" : "false");
	esb_sb_puts(sb, ",\"addr\":");
	esb_sb_put_json_str(sb, addr_hex);
	esb_sb_printf(sb,
		      ",\"prefix_bits\":%d,\"mode\":\"%s\",\"profile\":\"%s\","
		      "\"span_mhz\":%d,\"lo_hz\":%.0f,\"filter_mhz\":%d,\"rate_msps\":%d,"
		      "\"trim31\":%s,\"watchdog_s\":%d,"
		      "\"sic_attempts\":%llu,\"sic_recovered\":%llu,"
		      "\"mmse_irc_used\":%llu,\"chase3_repaired\":%llu}",
		      ft->active ? ft->prefix_bits : 40,
		      esb_focus_mode_name(ft->active ? ft->mode : ESB_FOCUS_OFF),
		      esb_focus_profile_name(ft->active ? fp->profile : ESB_FOCUS_PROF_NONE),
		      ft->active ? fp->span_mhz : -1,
		      ft->active ? fp->lo_hz : cur_lo_hz,
		      ft->active ? fp->filter_mhz : cur_filter_mhz,
		      ft->active ? fp->rate_msps : cur_rate_msps,
		      (ft->active && fp->use_trim31) ? "true" : "false",
		      timeout_ms / 1000,
		      (unsigned long long)(st ? st->sic_attempts : 0),
		      (unsigned long long)(st ? st->sic_recovered : 0),
		      (unsigned long long)(st ? st->mmse_irc_used : 0),
		      (unsigned long long)(st ? st->chase3_repaired : 0));
}

static void focus_apply_plan_locked(struct app_ctx *app, const struct esb_focus_plan *plan)
{
	app->focus_plan = *plan;
	app->band.active_lo_hz = plan->lo_hz;
	app->band.active_filter_mhz = plan->filter_mhz;
	app->band.active_ch_min = plan->ch_min;
	app->band.active_ch_max = plan->ch_max;
	app->band.active_ch_strict = plan->ch_strict;
	app->band.filter_reason = ESB_FILTER_FOCUS;

	app->req_filter_mhz = plan->filter_mhz;
	app->pending_filter = 1;
	app->req_trim31 = plan->use_trim31 ? 1 : 0;
	app->pending_trim31 = 1;
	app->req_lo_hz = plan->lo_hz;
	app->req_ch_min = plan->ch_min;
	app->req_ch_max = plan->ch_max;
	app->req_ch_strict = plan->ch_strict;
	app->pending_lo = 1;
	app->req_open_db = plan->open_db;
	app->pending_open_db = 1;
	{
		int cur_fs = (int)lrint(app->o->pipe.fs / 1e6);

		app->req_rate_msps = plan->rate_msps;
		app->pending_rate = (plan->rate_msps != cur_fs) ? 1 : 0;
	}
	if (app->pipe) {
		esb_pipe_set_focus(app->pipe, &app->focus);
		esb_pipe_set_open_db(app->pipe, plan->open_db);
	}
}

static void focus_unlock_locked(struct app_ctx *app)
{
	int was_active = app->focus.active;

	memset(&app->focus, 0, sizeof(app->focus));
	memset(&app->focus_plan, 0, sizeof(app->focus_plan));
	memset(&app->focus_wd, 0, sizeof(app->focus_wd));
	app->focus.mode = ESB_FOCUS_OFF;
	app->focus.prefix_bits = 40;
	app->focus_plan.span_mhz = -1;

	if (was_active && app->focus_saved.valid) {
		struct focus_saved_rf sv = app->focus_saved;

		app->focus_saved.valid = 0;
		app->o->band_mode = sv.band_mode;
		app->o->filter_mhz = sv.filter_mhz;
		app->o->pipe.lo_hz = sv.lo_hz;
		app->o->adaptive_filter = sv.adaptive_filter;
		app->o->pipe.open_db = sv.open_db;
		esb_band_ctrl_init(&app->band, sv.band_mode, sv.lo_hz, sv.filter_mhz,
				   sv.adaptive_filter, app->o->sweep_dwell_ms);

		app->req_filter_mhz = app->band.active_filter_mhz;
		app->pending_filter = 1;
		app->req_trim31 = 0;
		app->pending_trim31 = 1;
		app->req_lo_hz = app->band.active_lo_hz;
		app->req_ch_min = app->band.active_ch_min;
		app->req_ch_max = app->band.active_ch_max;
		app->req_ch_strict = app->band.active_ch_strict;
		app->pending_lo = 1;
		app->req_open_db = sv.open_db;
		app->pending_open_db = 1;
		{
			int cur_fs = (int)lrint(app->o->pipe.fs / 1e6);

			app->req_rate_msps = sv.rate_msps;
			app->pending_rate = (sv.rate_msps != cur_fs) ? 1 : 0;
		}
	} else {
		app->pending_rate = 0;
	}
	if (app->pipe) {
		esb_pipe_set_focus(app->pipe, &app->focus);
		esb_pipe_set_open_db(app->pipe, app->o->pipe.open_db);
	}
}

static int build_status_json(struct app_ctx *app, char *buf, size_t cap)
{
	struct esb_pipe_stats st = { 0 };
	struct esb_http_stats hs = { 0 };
	struct server_stats ps = { 0 };
	char *devs = malloc(65536);
	char gps_buf[384] = "{}";
	int rung, rung_ch[ESB_GAIN_CHAINS], per_chain_gain;
	int gain_mode, lna, lpf, filter_mhz, active_filter_mhz, file_err = 0;
	int inc_pay, try_xn, try_leg, crc8, adaptive_filter, sweep_dwell, sweep_dwell_ms;
	enum esb_band_mode band_mode;
	enum esb_filter_reason filter_reason;
	struct esb_focus_target focus_copy;
	struct esb_focus_plan focus_plan_copy;
	int focus_timeout_ms;
	double active_lo_hz;
	int cur_rate_msps;
	uint64_t oob_clips, clip_steps, follow_steps, sweep_steps, gain_steps;
	char state[32], error[256], pcap_listen[64], http_listen[64];
	struct esb_sb sb;

	if (!devs)
		return 0;
	strcpy(devs, "[]");
	pthread_mutex_lock(&app->lock);
	struct esb_pipe *p = app->pipe;
	rung = app->rung;
	rung_ch[0] = app->gain.ch[0].rung;
	rung_ch[1] = app->gain.ch[1].rung;
	per_chain_gain = app->per_chain_gain;
	gain_steps = app->gain.steps;
	gain_mode = app->o->gain_mode;
	lna = app->o->lna;
	lpf = app->o->lpf;
	band_mode = app->band.mode;
	active_lo_hz = app->band.active_lo_hz > 0.0 ? app->band.active_lo_hz : app->o->pipe.lo_hz;
	filter_mhz = app->band.base_filter_mhz > 0 ? app->band.base_filter_mhz : app->o->filter_mhz;
	active_filter_mhz = app->band.active_filter_mhz > 0 ? app->band.active_filter_mhz : filter_mhz;
	filter_reason = app->band.filter_reason;
	adaptive_filter = app->band.adaptive_enabled;
	sweep_dwell = app->band.sweep_dwell;
	sweep_dwell_ms = app->band.sweep_dwell_ms;
	cur_rate_msps = (int)lrint(app->o->pipe.fs / 1e6);
	focus_copy = app->focus;
	focus_plan_copy = app->focus_plan;
	focus_timeout_ms = app->focus_timeout_ms;
	oob_clips = app->oob_clips_total;
	clip_steps = app->band.clip_steps;
	follow_steps = app->band.follow_steps;
	sweep_steps = app->band.sweep_steps;
	inc_pay = app->o->pipe.include_payload;
	try_xn = app->o->pipe.scan.try_xn297;
	try_leg = app->o->pipe.scan.try_legacy;
	crc8 = app->o->pipe.scan.crc8;
	snprintf(state, sizeof(state), "%s", app->state);
	snprintf(error, sizeof(error), "%s", app->error);
	if (p) {
		esb_pipe_stats(p, &st);
		esb_pipe_devices_json(p, devs, 65536);
	}
	pthread_mutex_unlock(&app->lock);

	pthread_mutex_lock(&app->sink->lock);
	file_err = app->sink->file_err;
	pthread_mutex_unlock(&app->sink->lock);

	if (app->sink->http)
		esb_http_stats(app->sink->http, &hs);
	if (app->sink->pcap_srv)
		server_stats(app->sink->pcap_srv, &ps);
	locator_report(gps_buf, sizeof(gps_buf));

	struct esb_gain_rung r0 = esb_gain_ladder_rung(rung_ch[0]);
	struct esb_gain_rung r1 = esb_gain_ladder_rung(rung_ch[1]);
	struct esb_gain_rung rmax = esb_gain_ladder_rung(rung);
	int eff_lna = gain_mode == GAIN_AGC ? -1 : gain_mode == GAIN_AUTO ? rmax.lna : lna;
	int eff_lpf = gain_mode == GAIN_AGC ? -1 : gain_mode == GAIN_AUTO ? rmax.lpf : lpf;
	int lna_ch0 = gain_mode == GAIN_AGC ? -1 : gain_mode == GAIN_AUTO ? r0.lna : lna;
	int lna_ch1 = gain_mode == GAIN_AGC ? -1 : gain_mode == GAIN_AUTO ? r1.lna : lna;
	int lpf_ch0 = gain_mode == GAIN_AGC ? -1 : gain_mode == GAIN_AUTO ? r0.lpf : lpf;
	int lpf_ch1 = gain_mode == GAIN_AGC ? -1 : gain_mode == GAIN_AUTO ? r1.lpf : lpf;
	int pcap_port = app->sink->pcap_srv ? server_port(app->sink->pcap_srv) : app->o->pcap_port;

	if (pcap_port <= 0)
		pcap_port = app->o->pcap_port;
	snprintf(pcap_listen, sizeof(pcap_listen), "%s:%d", app->o->listen, pcap_port);
	snprintf(http_listen, sizeof(http_listen), "%s:%d", app->o->listen,
		 app->sink->http ? esb_http_port(app->sink->http) : app->o->http_port);

	esb_sb_init(&sb, buf, cap);
	esb_sb_puts(&sb, "{\"state\":");
	esb_sb_put_json_str(&sb, state);
	esb_sb_puts(&sb, ",\"error\":");
	esb_sb_put_json_str(&sb, error);
	if (file_err) {
		esb_sb_puts(&sb, ",\"write_error\":");
		esb_sb_put_json_str(&sb, strerror(file_err));
	}
	esb_sb_puts(&sb, ",\"pcap_listen\":");
	esb_sb_put_json_str(&sb, pcap_listen);
	esb_sb_puts(&sb, ",\"http_listen\":");
	esb_sb_put_json_str(&sb, http_listen);
	esb_sb_printf(&sb,
		      ",\"pcap_listening\":%s,\"pcap_clients\":%d,\"pcap_bytes\":%llu,"
		      "\"http_listening\":%s,\"sse_clients\":%d,\"http_requests\":%llu,\"http_bytes\":%llu,"
		      "\"rate_msps\":%d,\"dual_rx\":%s,\"follow\":%s,\"tracking\":%s,\"tracked_channels\":%d,"
		      "\"band_mode\":\"%s\",\"lo_hz\":%.0f,\"filter_mhz\":%d,\"active_filter_mhz\":%d,"
		      "\"filter_reason\":\"%s\",\"adaptive_filter\":%s,\"sweep_dwell\":%d,\"sweep_dwell_ms\":%d,"
		      "\"oob_clips\":%llu,\"adaptive_clip_steps\":%llu,\"adaptive_follow_steps\":%llu,\"sweep_steps\":%llu,"
		      "\"gain\":\"%s\",\"lna\":%d,\"lpf\":%d,\"lna_ch\":[%d,%d],\"lpf_ch\":[%d,%d],"
		      "\"per_chain_gain\":%s,\"gain_steps\":%llu,\"noise_dbm\":%.1f,"
		      "\"payloads\":%s,\"xn297\":%s,\"legacy\":%s,\"crc8\":%s,"
		      "\"slices\":%llu,\"slices_lost\":%llu,\"bursts\":%llu,\"bursts_dropped\":%llu,"
		      "\"bursts_lapped\":%llu,\"images\":%llu,\"packets\":%llu,\"packets_confirmed\":%llu,\"duplicates\":%llu,"
		      "\"chase1_repaired\":%llu,\"chase2_repaired\":%llu,\"chase3_repaired\":%llu,\"preamble_rescued\":%llu,"
		      "\"devices_total\":%d,\"devices_confirmed\":%d,\"converted\":%llu,\"queued\":%d,"
		      "\"ddc_fast\":%llu,\"ddc_mrc\":%llu,\"ddc_batched\":%llu,"
		      "\"irc_attempts\":%llu,\"irc_recovered\":%llu,\"mmse_irc_used\":%llu,"
		      "\"sic_attempts\":%llu,\"sic_recovered\":%llu,"
		      "\"mlse_attempts\":%llu,\"mlse_recovered\":%llu,"
		      "\"top_burst_ch\":[",
		      ps.listening ? "true" : "false", ps.connected, (unsigned long long)ps.sent,
		      hs.listening ? "true" : "false", hs.sse_clients,
		      (unsigned long long)hs.requests, (unsigned long long)hs.bytes_sent,
		      cur_rate_msps, app->o->pipe.dual_rx ? "true" : "false",
		      app->o->pipe.follow ? "true" : "false", st.tracking ? "true" : "false", st.tracked_channels,
		      esb_band_mode_name(band_mode), active_lo_hz, filter_mhz, active_filter_mhz,
		      esb_filter_reason_name(filter_reason), adaptive_filter ? "true" : "false",
		      sweep_dwell, sweep_dwell_ms,
		      (unsigned long long)oob_clips, (unsigned long long)clip_steps,
		      (unsigned long long)follow_steps, (unsigned long long)sweep_steps,
		      gain_mode == GAIN_AGC ? "agc" : gain_mode == GAIN_AUTO ? "auto" : "fixed",
		      eff_lna, eff_lpf, lna_ch0, lna_ch1, lpf_ch0, lpf_ch1,
		      per_chain_gain ? "true" : "false", (unsigned long long)gain_steps,
		      (double)app->o->pipe.noise_dbm,
		      inc_pay ? "true" : "false", try_xn ? "true" : "false",
		      try_leg ? "true" : "false", crc8 ? "true" : "false",
		      (unsigned long long)st.slices, (unsigned long long)st.slices_lost,
		      (unsigned long long)st.bursts, (unsigned long long)st.bursts_dropped,
		      (unsigned long long)st.bursts_lapped, (unsigned long long)st.images, (unsigned long long)st.packets,
		      (unsigned long long)st.packets_confirmed, (unsigned long long)st.duplicates,
		      (unsigned long long)st.chase1_repaired, (unsigned long long)st.chase2_repaired,
		      (unsigned long long)st.chase3_repaired, (unsigned long long)st.preamble_rescued,
		      st.devices_total, st.devices_confirmed, (unsigned long long)st.converted,
		      st.queued,
		      (unsigned long long)st.ddc_fast, (unsigned long long)st.ddc_mrc, (unsigned long long)st.ddc_batched,
		      (unsigned long long)st.irc_attempts, (unsigned long long)st.irc_recovered,
		      (unsigned long long)st.mmse_irc_used,
		      (unsigned long long)st.sic_attempts, (unsigned long long)st.sic_recovered,
		      (unsigned long long)st.mlse_attempts, (unsigned long long)st.mlse_recovered);
	{
		int used[ESB_NCHAN] = { 0 };

		for (int k = 0; k < 24; k++) {
			int best = -1;

			for (int c = 0; c < ESB_NCHAN; c++) {
				if (!used[c] && st.ch_bursts[c] > 0 &&
				    (best < 0 || st.ch_bursts[c] > st.ch_bursts[best]))
					best = c;
			}
			if (best < 0)
				break;
			used[best] = 1;
			if (k > 0)
				esb_sb_puts(&sb, ",");
			esb_sb_printf(&sb, "[%d,%llu,%llu,%llu]", best,
				      (unsigned long long)st.ch_bursts[best],
				      (unsigned long long)st.ch_dropped[best],
				      (unsigned long long)st.ch_packets[best]);
		}
	}
	esb_sb_puts(&sb, "],");
	sb_append_focus_json(&sb, &focus_copy, &focus_plan_copy, &st, focus_timeout_ms,
			     active_lo_hz, active_filter_mhz, cur_rate_msps);
	esb_sb_printf(&sb, ",\"gps\":%s,\"devices\":%s}\n", gps_buf, devs);
	free(devs);
	return (int)sb.len;
}

static int on_http_status(void *ctx, char *buf, size_t cap)
{
	return build_status_json((struct app_ctx *)ctx, buf, cap);
}

static int on_http_devices(void *ctx, char *buf, size_t cap)
{
	return build_devices_json((struct app_ctx *)ctx, buf, cap);
}

static const char *json_find_val(const char *body, const char *key)
{
	char pat[64];
	int plen = snprintf(pat, sizeof(pat), "\"%s\"", key);

	if (plen <= 0 || (size_t)plen >= sizeof(pat))
		return NULL;
	for (const char *p = body; (p = strstr(p, pat)) != NULL; p += plen) {
		if (p > body) {
			const char *prev = p - 1;

			while (prev > body && isspace((unsigned char)*prev))
				prev--;
			if (*prev != '{' && *prev != ',')
				continue;
		}
		const char *after = p + plen;

		while (*after && isspace((unsigned char)*after))
			after++;
		if (*after != ':')
			continue;
		after++;
		while (*after && isspace((unsigned char)*after))
			after++;
		return after;
	}
	return NULL;
}

static int json_get_str(const char *body, const char *key, char *out, size_t cap)
{
	const char *p = json_find_val(body, key);

	if (!p || *p != '"')
		return 0;
	p++;
	size_t i = 0;

	while (*p && *p != '"' && i + 1 < cap)
		out[i++] = *p++;
	out[i] = '\0';
	return *p == '"';
}

static int json_get_bool(const char *body, const char *key, int *out)
{
	const char *p = json_find_val(body, key);

	if (!p)
		return 0;
	if (!strncmp(p, "true", 4) && !isalnum((unsigned char)p[4])) {
		*out = 1;
		return 1;
	}
	if (!strncmp(p, "false", 5) && !isalnum((unsigned char)p[5])) {
		*out = 0;
		return 1;
	}
	return 0;
}

static int json_get_int(const char *body, const char *key, long *out)
{
	const char *p = json_find_val(body, key);

	if (!p)
		return 0;
	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	char *end;
	errno = 0;
	long v = strtol(p, &end, 10);

	if (end == p || errno == ERANGE)
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}')
		return 0;
	*out = v;
	return 1;
}

static void format_control_resp(struct app_ctx *app, char *resp, size_t resp_cap)
{
	struct esb_pipe_stats st = { 0 };
	struct esb_sb sb;

	pthread_mutex_lock(&app->lock);
	int gm = app->o->gain_mode;
	enum esb_band_mode bm = app->band.mode;
	double lo_hz = app->band.active_lo_hz > 0.0 ? app->band.active_lo_hz : app->o->pipe.lo_hz;
	int f = app->band.base_filter_mhz > 0 ? app->band.base_filter_mhz : app->o->filter_mhz;
	int af = app->band.active_filter_mhz > 0 ? app->band.active_filter_mhz : f;
	enum esb_filter_reason fr = app->band.filter_reason;
	int adapt = app->band.adaptive_enabled;
	int inc_pay = app->o->pipe.include_payload;
	int xn = app->o->pipe.scan.try_xn297;
	int leg = app->o->pipe.scan.try_legacy;
	int crc8 = app->o->pipe.scan.crc8;
	int cur_rate_msps = (int)lrint(app->o->pipe.fs / 1e6);
	struct esb_focus_target ft = app->focus;
	struct esb_focus_plan fp = app->focus_plan;
	int fto = app->focus_timeout_ms;

	if (app->pipe)
		esb_pipe_stats(app->pipe, &st);
	pthread_mutex_unlock(&app->lock);

	esb_sb_init(&sb, resp, resp_cap);
	esb_sb_printf(&sb,
		      "{\"ok\":true,\"gain\":\"%s\",\"band_mode\":\"%s\",\"lo_hz\":%.0f,"
		      "\"filter_mhz\":%d,\"active_filter_mhz\":%d,\"filter_reason\":\"%s\","
		      "\"adaptive_filter\":%s,\"rate_msps\":%d,"
		      "\"payloads\":%s,\"xn297\":%s,\"legacy\":%s,\"crc8\":%s,",
		      gm == GAIN_AGC ? "agc" : gm == GAIN_AUTO ? "auto" : "fixed",
		      esb_band_mode_name(bm), lo_hz, f, af, esb_filter_reason_name(fr),
		      adapt ? "true" : "false", cur_rate_msps,
		      inc_pay ? "true" : "false", xn ? "true" : "false",
		      leg ? "true" : "false", crc8 ? "true" : "false");
	sb_append_focus_json(&sb, &ft, &fp, &st, fto, lo_hz, af, cur_rate_msps);
	esb_sb_puts(&sb, "}\n");
}

static int on_http_control(void *ctx, const char *method, const char *body, char *resp, size_t resp_cap)
{
	struct app_ctx *app = ctx;
	char val[64];
	int bv = 0;
	long num = 0;

	if (!strcmp(method, "GET")) {
		format_control_resp(app, resp, resp_cap);
		return 200;
	}

	/* Validate RF and Focus control fields before mutating any state. */
	int have_bm = 0, have_filter = 0, have_gain = 0;
	int have_focus_addr = 0, focus_clear = 0, have_focus_prefix = 0, have_focus_mode = 0;
	int have_focus_timeout = 0;
	enum esb_band_mode req_bm = ESB_BAND_WIDE;
	int req_gm = GAIN_AUTO, req_lna = 0, req_lpf = 0;
	uint8_t req_faddr[ESB_ADDR_MAX] = { 0 };
	int req_faddr_len = 0, req_fprefix = 40, parsed_fprefix = 0;
	enum esb_focus_mode req_fmode = ESB_FOCUS_AUTO;
	long req_ftimeout_s = ESB_FOCUS_WATCHDOG_DEFAULT_MS / 1000;

	if (json_get_str(body, "gain", val, sizeof(val))) {
		if (!strcmp(val, "auto")) {
			req_gm = GAIN_AUTO;
		} else if (!strcmp(val, "agc")) {
			req_gm = GAIN_AGC;
		} else if (parse_gain_pair(val, &req_lna, &req_lpf) == 0) {
			req_gm = GAIN_FIXED;
		} else {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"gain must be auto, agc, or LNA,LPF\"}\n");
			return 400;
		}
		have_gain = 1;
	}
	if (json_get_str(body, "band_mode", val, sizeof(val))) {
		if (esb_band_mode_parse(val, &req_bm) != 0) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"band_mode must be wide, ism, oob or sweep160\"}\n");
			return 400;
		}
		have_bm = 1;
	}
	if (json_get_int(body, "filter_mhz", &num)) {
		if (!valid_filter_mhz(num)) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"filter_mhz must be 20, 40, 80, 160 or 320\"}\n");
			return 400;
		}
		have_filter = 1;
	}
	if (json_find_val(body, "focus_addr")) {
		if (!json_get_str(body, "focus_addr", val, sizeof(val))) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"focus_addr must be a hex address string\"}\n");
			return 400;
		}
		have_focus_addr = 1;
		if (val[0] == '\0') {
			focus_clear = 1;
		} else if (esb_focus_parse_addr(val, req_faddr, &req_faddr_len, &parsed_fprefix) != 0) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"focus_addr must be 3..5 byte hex (optional /38 or /40)\"}\n");
			return 400;
		}
	}
	if (json_find_val(body, "focus_prefix_bits")) {
		long pbits = 0;

		if (!json_get_int(body, "focus_prefix_bits", &pbits) || (pbits != 38 && pbits != 40)) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"focus_prefix_bits must be 38 or 40\"}\n");
			return 400;
		}
		req_fprefix = (int)pbits;
		have_focus_prefix = 1;
	} else if (parsed_fprefix > 0) {
		req_fprefix = parsed_fprefix;
		have_focus_prefix = 1;
	}
	if (json_find_val(body, "focus_mode")) {
		if (!json_get_str(body, "focus_mode", val, sizeof(val)) ||
		    esb_focus_mode_parse(val, &req_fmode) != 0) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"focus_mode must be auto, narrow, wide or off\"}\n");
			return 400;
		}
		have_focus_mode = 1;
		if (req_fmode == ESB_FOCUS_OFF)
			focus_clear = 1;
	}
	if (json_find_val(body, "focus_timeout_s")) {
		if (!json_get_int(body, "focus_timeout_s", &req_ftimeout_s) ||
		    req_ftimeout_s < 0 || req_ftimeout_s > 600) {
			snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"focus_timeout_s must be 0..600\"}\n");
			return 400;
		}
		have_focus_timeout = 1;
	}
	if (have_focus_addr && !focus_clear && req_fprefix == 38 && req_faddr_len < 5) {
		snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"focus_prefix_bits=38 requires a 5-byte address\"}\n");
		return 400;
	}

	pthread_mutex_lock(&app->lock);
	if (have_focus_mode && !focus_clear && !have_focus_addr && !app->focus.active) {
		pthread_mutex_unlock(&app->lock);
		snprintf(resp, resp_cap, "{\"ok\":false,\"error\":\"focus_addr required to enable focus mode\"}\n");
		return 400;
	}

	int f_pay = -1, f_xn = -1, f_leg = -1, f_crc8 = -1;

	if (json_get_bool(body, "payloads", &bv)) {
		app->o->pipe.include_payload = bv;
		f_pay = bv;
	}
	if (json_get_bool(body, "xn297", &bv)) {
		app->o->pipe.scan.try_xn297 = bv;
		f_xn = bv;
	}
	if (json_get_bool(body, "legacy", &bv)) {
		app->o->pipe.scan.try_legacy = bv;
		f_leg = bv;
	}
	if (json_get_bool(body, "crc8", &bv)) {
		app->o->pipe.scan.crc8 = bv;
		f_crc8 = bv;
	}
	if (app->pipe && (f_pay >= 0 || f_xn >= 0 || f_leg >= 0 || f_crc8 >= 0))
		esb_pipe_set_flags(app->pipe, f_pay, f_xn, f_leg, f_crc8);

	if (have_gain) {
		app->o->gain_mode = req_gm;
		app->req_gain_mode = req_gm;
		if (req_gm == GAIN_FIXED) {
			app->o->lna = req_lna;
			app->o->lpf = req_lpf;
			app->req_lna = req_lna;
			app->req_lpf = req_lpf;
		}
		app->pending_gain_change = 1;
	}
	if (json_get_bool(body, "adaptive_filter", &bv)) {
		struct esb_band_action act;

		app->o->adaptive_filter = bv;
		esb_band_ctrl_set_adaptive(&app->band, bv, &act);
		if (!app->focus.active && act.set_filter) {
			app->req_filter_mhz = act.filter_mhz;
			app->pending_filter = 1;
		}
	}
	if (have_bm) {
		struct esb_band_action act;

		if (app->focus.active)
			focus_unlock_locked(app);
		app->o->band_mode = req_bm;
		esb_band_ctrl_set_mode(&app->band, req_bm, have_filter ? (int)num : 0, &act);
		app->o->filter_mhz = app->band.base_filter_mhz;
		app->o->pipe.lo_hz = app->band.active_lo_hz;
		if (act.set_filter) {
			app->req_filter_mhz = act.filter_mhz;
			app->pending_filter = 1;
		}
		if (act.set_lo) {
			app->req_lo_hz = act.lo_hz;
			app->req_ch_min = act.ch_min;
			app->req_ch_max = act.ch_max;
			app->req_ch_strict = act.ch_strict;
			app->pending_lo = 1;
		}
	} else if (have_filter) {
		struct esb_band_action act;

		app->o->filter_mhz = (int)num;
		esb_band_ctrl_set_filter(&app->band, (int)num, &act);
		if (!app->focus.active && act.set_filter) {
			app->req_filter_mhz = act.filter_mhz;
			app->pending_filter = 1;
		}
	}

	if (have_focus_timeout)
		app->focus_timeout_ms = (int)(req_ftimeout_s * 1000);

	if (focus_clear) {
		focus_unlock_locked(app);
	} else if (have_focus_addr || have_focus_mode || have_focus_prefix) {
		if (!app->focus.active) {
			app->focus_saved.valid = 1;
			app->focus_saved.band_mode = app->band.mode;
			app->focus_saved.lo_hz = app->band.base_lo_hz > 0.0 ? app->band.base_lo_hz : app->o->pipe.lo_hz;
			app->focus_saved.filter_mhz = app->band.base_filter_mhz > 0 ? app->band.base_filter_mhz : app->o->filter_mhz;
			app->focus_saved.rate_msps = (int)lrint(app->o->pipe.fs / 1e6);
			app->focus_saved.adaptive_filter = app->band.adaptive_enabled;
			app->focus_saved.open_db = app->o->pipe.open_db;
		}
		if (have_focus_addr) {
			memcpy(app->focus.addr, req_faddr, ESB_ADDR_MAX);
			app->focus.addr_len = req_faddr_len;
		}
		if (have_focus_prefix)
			app->focus.prefix_bits = req_fprefix;
		else if (!app->focus.active || have_focus_addr)
			app->focus.prefix_bits = 40;
		if (have_focus_mode)
			app->focus.mode = req_fmode;
		else if (!app->focus.active)
			app->focus.mode = ESB_FOCUS_AUTO;
		app->focus.active = 1;

		uint64_t ch_lo = 0, ch_hi = 0;
		int rate_bps = 0, plen = -1;
		enum esb_kind kind = ESB_ENHANCED;
		int matched = 0;

		if (app->pipe)
			matched = esb_pipe_focus_target_info(app->pipe, app->focus.addr, app->focus.addr_len,
							     app->focus.prefix_bits, &ch_lo, &ch_hi,
							     &rate_bps, &kind, &plen);
		app->focus.ch_lo = ch_lo;
		app->focus.ch_hi = ch_hi;
		app->focus.rate_bps = rate_bps;
		app->focus.kind = kind;
		app->focus.have_kind = matched > 0 ? 1 : 0;
		app->focus.payload_len = plen;

		struct esb_focus_plan plan;
		double cur_lo = app->band.active_lo_hz > 0.0 ? app->band.active_lo_hz : app->o->pipe.lo_hz;
		int cur_f = app->band.active_filter_mhz > 0 ? app->band.active_filter_mhz : app->o->filter_mhz;

		esb_focus_select_plan(app->focus.mode, ch_lo, ch_hi, cur_lo, cur_f, &plan);
		esb_focus_watchdog_init(&app->focus_wd, app->focus.mode, app->focus_timeout_ms);
		focus_apply_plan_locked(app, &plan);
	}

	if (json_get_bool(body, "clear_devices", &bv) && bv) {
		if (app->pipe)
			esb_pipe_clear_devices(app->pipe);
	}
	pthread_mutex_unlock(&app->lock);

	format_control_resp(app, resp, resp_cap);
	return 200;
}

/* ---- replay mode (raw 14-bit, --ci16, --cf32) ------------------------------------------------- */

static int gain_steps(const char *text, double fs, int64_t *at, float *less_db)
{
	double before = -1;
	int n = 0;

	while (*text) {
		char *end;
		const double s = strtod(text, &end);

		if (end == text || *end != ':' || !(s >= 0 && s > before && s < 1e6) || n == ESB_GAINS)
			return -1;
		text = end + 1;
		if (!strncmp(text, "unknown", 7)) {
			less_db[n] = ESB_GAIN_UNKNOWN;
			end = (char *)text + 7;
		} else {
			less_db[n] = strtof(text, &end);
			if (end == text || !(less_db[n] >= 0 && less_db[n] <= 100))
				return -1;
		}
		if (*end && (*end != ',' || !end[1]))
			return -1;
		at[n++] = (int64_t)llround(s * fs);
		before = s;
		text = *end ? end + 1 : end;
	}
	return n ? n : -1;
}

struct fixes {
	struct gps_fix *v;
	size_t n, cap;
};

static void keep_fix(void *ctx, const struct gps_fix *fix)
{
	struct fixes *k = ctx;

	if (!fix->utc_ns)
		return;
	if (k->n == k->cap) {
		size_t cap = k->cap ? 2 * k->cap : 64;
		struct gps_fix *v = realloc(k->v, cap * sizeof(*v));

		if (!v)
			return;
		k->v = v;
		k->cap = cap;
	}
	k->v[k->n++] = *fix;
}

static int read_fixes(const char *path, struct fixes *out)
{
	struct gps *g = gps_new(keep_fix, out);
	FILE *f = fopen(path, "rb");
	char buf[4096];
	size_t n;

	if (!g || !f) {
		if (f)
			fclose(f);
		gps_free(g);
		return -1;
	}
	while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
		gps_feed(g, buf, n);
	gps_feed(g, "\n", 1);
	fclose(f);
	gps_free(g);
	return out->n ? 0 : -1;
}

static uint32_t pack14(int vi, int vq)
{
	if (vi > 8191)
		vi = 8191;
	else if (vi < -8192)
		vi = -8192;
	if (vq > 8191)
		vq = 8191;
	else if (vq < -8192)
		vq = -8192;
	return (((uint32_t)vi & 0x3fffu) << 16) | ((uint32_t)vq & 0x3fffu);
}

static int write_text_file(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");

	if (!f) {
		say("%s: %s", path, strerror(errno));
		return -1;
	}
	int err = 0;

	if (fputs(text, f) == EOF || fflush(f) == EOF || ferror(f))
		err = errno ? errno : EIO;
	if (fclose(f) != 0 && !err)
		err = errno ? errno : EIO;
	if (err) {
		say("%s: %s", path, strerror(err));
		return -1;
	}
	return 0;
}

static int replay(struct app_ctx *app)
{
	const struct options *o = app->o;
	const uint32_t slots = 1536;
	struct esb_pipe_cfg cfg = o->pipe;
	struct esb_pipe_stats st;
	struct esb_ring_view view = { 0 };
	struct stat sb;
	struct esb_pipe *p = NULL;
	struct fixes fixes = { 0 };
	int64_t step_at[ESB_GAINS];
	float step_less_db[ESB_GAINS];
	int n_steps = 0, rc = 1;
	uint64_t n, completed, epoch = 0;
	struct timespec began, ended, cpu_began, cpu_ended;
	uint32_t *ctrl = NULL;
	uint32_t *cf32_packed = NULL;
	void *mapped = MAP_FAILED;
	size_t map_len = 0;
	size_t bytes_per_sample = (o->fmt == FMT_CF32) ? 8u : 4u;
	int fd = open(o->replay, O_RDONLY | O_CLOEXEC);

	if (fd < 0 || fstat(fd, &sb)) {
		say("%s: %s", o->replay, strerror(errno));
		if (fd >= 0)
			close(fd);
		return 1;
	}
	n = (uint64_t)sb.st_size / ((uint64_t)ESB_SLICE_SAMPLES * bytes_per_sample);
	if (!n) {
		say("%s: not a recording of whole slices", o->replay);
		close(fd);
		return 1;
	}
	map_len = (size_t)(n * (uint64_t)ESB_SLICE_SAMPLES * bytes_per_sample);
	mapped = mmap(NULL, map_len, PROT_READ | (o->fmt == FMT_CI16 ? PROT_WRITE : 0), MAP_PRIVATE, fd, 0);
	close(fd);
	ctrl = malloc((size_t)(n + slots + 65) * sizeof(*ctrl));
	if (mapped == MAP_FAILED || !ctrl) {
		say("%s: cannot map recording or allocate ring control", o->replay);
		goto out;
	}

	const uint8_t *slices_ptr = (const uint8_t *)mapped;

	if (o->fmt == FMT_CI16) {
		uint32_t *words = mapped;

		for (uint64_t i = 0; i < n * ESB_SLICE_SAMPLES; i++) {
			int vi = (int16_t)(words[i] & 0xffffu);
			int vq = (int16_t)(words[i] >> 16);

			words[i] = pack14(vi, vq);
		}
	} else if (o->fmt == FMT_CF32) {
		cf32_packed = malloc((size_t)n * ESB_SLICE_BYTES);
		if (!cf32_packed) {
			say("%s: out of memory converting cf32", o->replay);
			goto out;
		}
		const float *fl = (const float *)mapped;
		uint64_t ns = n * ESB_SLICE_SAMPLES;

		for (uint64_t i = 0; i < ns; i++) {
			int vi = (int)lroundf(fl[2 * i] * 8191.0f);
			int vq = (int)lroundf(fl[2 * i + 1] * 8191.0f);

			cf32_packed[i] = pack14(vi, vq);
		}
		slices_ptr = (const uint8_t *)cf32_packed;
	}

	for (uint64_t i = 0; i < n + slots + 65; i++)
		ctrl[i] = (uint32_t)ESB_SLICE_BYTES << 16;
	completed = n;
	view.completed = &completed;
	view.ctrl = ctrl;
	view.slices = slices_ptr;
	view.n_slices = (uint32_t)(n + slots + 65);
	view.slots = slots;
	view.final = 1;
	view.dual_rx = cfg.dual_rx ? 1 : 0;
	if (!o->drop_given)
		cfg.drop_s = 1e9;

	clock_gettime(CLOCK_MONOTONIC, &began);
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_began);
	if (o->gps && read_fixes(o->gps, &fixes)) {
		say("%s: could not read GPS fixes", o->gps);
		goto out;
	}
	if (o->gain_steps && (n_steps = gain_steps(o->gain_steps, cfg.fs, step_at, step_less_db)) < 0) {
		say("--gain-steps: invalid format");
		goto out;
	}
	p = esb_pipe_new(&cfg, &view, emit_pcap, emit_event, app->sink);
	if (!p) {
		say("cannot create pipeline");
		goto out;
	}
	pthread_mutex_lock(&app->lock);
	app->pipe = p;
	if (app->focus.active) {
		esb_pipe_set_focus(p, &app->focus);
		if (app->focus_plan.open_db >= 1.0f)
			esb_pipe_set_open_db(p, app->focus_plan.open_db);
	}
	snprintf(app->state, sizeof(app->state), "replaying");
	pthread_mutex_unlock(&app->lock);

	if (fixes.n)
		epoch = fixes.v[0].utc_ns;
	for (size_t i = 0; i < fixes.n; i++)
		esb_pipe_fix(p, (int64_t)llround(((double)fixes.v[i].utc_ns - (double)epoch) / 1e9 * cfg.fs), &fixes.v[i]);
	free(fixes.v);
	fixes.v = NULL;
	for (int i = 0; i < n_steps; i++)
		esb_pipe_gain(p, step_at[i], step_less_db[i]);

	if (esb_pipe_start(p, 0, epoch)) {
		say("cannot start pipeline");
		goto out;
	}
	esb_pipe_drain(p, n);
	esb_pipe_stats(p, &st);
	clock_gettime(CLOCK_MONOTONIC, &ended);
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu_ended);

	if (o->write_json_path) {
		char *jbuf = malloc(131072);

		if (!jbuf || build_devices_json(app, jbuf, 131072) <= 0 || write_text_file(o->write_json_path, jbuf)) {
			free(jbuf);
			goto out;
		}
		free(jbuf);
	}

	printf("{\"slices\":%llu,\"bursts\":%llu,\"bursts_dropped\":%llu,\"images\":%llu,"
	       "\"packets\":%llu,\"packets_confirmed\":%llu,\"duplicates\":%llu,"
	       "\"chase1_repaired\":%llu,\"chase2_repaired\":%llu,\"chase3_repaired\":%llu,\"preamble_rescued\":%llu,"
	       "\"irc_attempts\":%llu,\"irc_recovered\":%llu,\"mmse_irc_used\":%llu,"
	       "\"sic_attempts\":%llu,\"sic_recovered\":%llu,"
	       "\"mlse_attempts\":%llu,\"mlse_recovered\":%llu,"
	       "\"devices_total\":%d,\"devices_confirmed\":%d,\"pcap_records\":%llu,"
	       "\"events\":%llu,\"converted\":%llu,\"located\":%llu,"
	       "\"seconds\":%.6f,\"elapsed_s\":%.6f,\"cpu_s\":%.6f}\n",
	       (unsigned long long)st.slices, (unsigned long long)st.bursts,
	       (unsigned long long)st.bursts_dropped, (unsigned long long)st.images,
	       (unsigned long long)st.packets, (unsigned long long)st.packets_confirmed,
	       (unsigned long long)st.duplicates,
	       (unsigned long long)st.chase1_repaired, (unsigned long long)st.chase2_repaired,
	       (unsigned long long)st.chase3_repaired, (unsigned long long)st.preamble_rescued,
	       (unsigned long long)st.irc_attempts, (unsigned long long)st.irc_recovered,
	       (unsigned long long)st.mmse_irc_used,
	       (unsigned long long)st.sic_attempts, (unsigned long long)st.sic_recovered,
	       (unsigned long long)st.mlse_attempts, (unsigned long long)st.mlse_recovered,
	       st.devices_total, st.devices_confirmed,
	       (unsigned long long)atomic_load(&app->sink->pcap_records),
	       (unsigned long long)atomic_load(&app->sink->events),
	       (unsigned long long)st.converted, (unsigned long long)st.located,
	       (double)n * (double)esb_ring_slice_samples(&view) / cfg.fs,
	       (double)(ended.tv_sec - began.tv_sec) + (double)(ended.tv_nsec - began.tv_nsec) / 1e9,
	       (double)(cpu_ended.tv_sec - cpu_began.tv_sec) + (double)(cpu_ended.tv_nsec - cpu_began.tv_nsec) / 1e9);

	rc = 0;
out:
	pthread_mutex_lock(&app->lock);
	app->pipe = NULL;
	snprintf(app->state, sizeof(app->state), "done");
	pthread_mutex_unlock(&app->lock);
	esb_pipe_free(p);
	free(fixes.v);
	free(ctrl);
	free(cf32_packed);
	if (mapped != MAP_FAILED)
		munmap(mapped, map_len);
	return rc;
}

/* ---- live unit radio session (reuses sniffer/src/radio.c) ------------------------------------- */

static int dev_ctl(void *ctx, const uint32_t *addr, const uint32_t *val, int n, uint32_t read_addr,
		   uint32_t *read, int n_read)
{
	struct device *d = ctx;
	struct w1700k_sdr_ctl c = { .count = (uint32_t)n, .read_count = (uint32_t)n_read,
				    .read_address = read_addr, .timeout_ms = 2000 };

	for (int i = 0; i < n; i++) {
		c.address[i] = addr[i];
		c.value[i] = val[i];
	}
	if (ioctl(d->fd, W1700K_SDR_CTL, &c) < 0)
		return -errno;
	for (int i = 0; i < n_read; i++)
		read[i] = c.read[i];
	return 0;
}

static void dev_nap(void *ctx, int ms)
{
	(void)ctx;
	usleep((useconds_t)ms * 1000);
}

static int dev_open(struct device *d, const char *path)
{
	struct w1700k_sdr_info info = { 0 };

	d->fd = open(path, O_RDWR | O_CLOEXEC);
	if (d->fd < 0 || ioctl(d->fd, W1700K_SDR_GET_INFO, &info) < 0) {
		say("%s: %s", path, strerror(errno));
		if (d->fd >= 0) {
			close(d->fd);
			d->fd = -1;
		}
		return -1;
	}
	if (info.abi_version != W1700K_SDR_ABI_VERSION ||
	    (info.capabilities & (W1700K_SDR_CAP_STREAM_RX | W1700K_SDR_CAP_CTL)) !=
	    (W1700K_SDR_CAP_STREAM_RX | W1700K_SDR_CAP_CTL)) {
		say("%s: driver ABI %u, this program's %u", path, info.abi_version, W1700K_SDR_ABI_VERSION);
		close(d->fd);
		d->fd = -1;
		return -1;
	}
	return 0;
}

static int dev_map(struct device *d)
{
	struct w1700k_sdr_stream_rx g = { 0 };
	const struct w1700k_sdr_stream_ring *ring;

	if (d->map) {
		munmap(d->map, d->map_len);
		d->map = NULL;
	}
	if (ioctl(d->fd, W1700K_SDR_STREAM_RX, &g) < 0 || g.slice_bytes != ESB_SLICE_BYTES) {
		say("stream ring geometry: %s", strerror(errno));
		return -1;
	}
	d->map_len = (size_t)g.header_bytes + (size_t)g.slices * g.slice_bytes;
	d->map = mmap(NULL, d->map_len, PROT_READ, MAP_SHARED, d->fd, 0);
	if (d->map == MAP_FAILED) {
		d->map = NULL;
		say("mapping stream ring: %s", strerror(errno));
		return -1;
	}
	ring = d->map;
	d->view = (struct esb_ring_view){
		.completed = (const uint64_t *)&ring->completed,
		.ctrl = ring->ctrl,
		.slices = (const uint8_t *)d->map + g.header_bytes,
		.n_slices = g.slices,
		.slots = g.slots,
	};
	return 0;
}

static void dev_unmap(struct device *d)
{
	if (d->map)
		munmap(d->map, d->map_len);
	d->map = NULL;
}

static void *pump_main(void *arg)
{
	struct device *d = arg;
	sigset_t set;

	sigfillset(&set);
	sigdelset(&set, SIGUSR1);
	pthread_sigmask(SIG_SETMASK, &set, NULL);
	if (d->cpu >= 0) {
		cpu_set_t cpus;

		CPU_ZERO(&cpus);
		CPU_SET(d->cpu, &cpus);
		sched_setaffinity(0, sizeof(cpus), &cpus);
	}
	setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), -20);
	d->rc = ioctl(d->fd, W1700K_SDR_STREAM_RX, &d->rx);
	d->err = errno;
	atomic_store(&d->done, 1);
	return NULL;
}

static int stream_stop(struct device *d, const struct radio_io *io, uint32_t req)
{
	struct radio_err err;
	uint32_t res;

	while (!atomic_load(&d->done)) {
		pthread_kill(d->pump, SIGUSR1);
		usleep(10000);
	}
	pthread_join(d->pump, NULL);
	for (int waited = 0; waited < 6000; waited += 100) {
		int arc = radio_acked(io, req, &res, &err);

		if (arc == 1)
			return 1;
		if (arc < 0)
			return 0;
		usleep(100000);
	}
	return 0;
}

static int stream_start(struct device *d, const struct radio_io *io, uint32_t *req, struct radio_err *err)
{
	const uint32_t args[4] = {
		RADIO_PACKING_RAW,
		d->view.dual_rx ? RADIO_STREAM_PATHS_TWO : RADIO_STREAM_PATHS_ONE,
		0, 0,
	};
	uint32_t res = 0, word = 0;

	if (radio_post(io, RADIO_OP_STREAM, args, req, err))
		return -1;
	usleep(50000);
	int ack = radio_acked(io, *req, &res, err);

	if (ack != 0) {
		if (ack > 0)
			snprintf(err->text, sizeof(err->text), "WM refused stream (result %#x)", res);
		return -1;
	}
	d->rx = (struct w1700k_sdr_stream_rx){
		.timeout_ms = W1700K_SDR_STREAM_TIMEOUT_MAX, .idle_ms = 300,
		.go_address = MT7996_PROBE_WM_GO, .go_value = MT7996_PROBE_GO_MAGIC,
		.stop_address = MT7996_PROBE_WM_GO, .stop_value = MT7996_PROBE_STOP_MAGIC,
	};
	atomic_store(&d->done, 0);
	if (pthread_create(&d->pump, NULL, pump_main, d)) {
		const uint32_t stop_addr = MT7996_PROBE_WM_GO, stop_val = MT7996_PROBE_STOP_MAGIC;

		io->ctl(io->ctx, &stop_addr, &stop_val, 1, 0, NULL, 0);
		snprintf(err->text, sizeof(err->text), "no thread for pump");
		return -1;
	}
	for (int waited = 0; waited < 10000 && !stopping; waited += 100) {
		usleep(100000);
		if (atomic_load(&d->done))
			break;
		if (!io->ctl(io->ctx, NULL, NULL, 0, MT7996_PROBE_WM_GO, &word, 1) && !word)
			return 0;
	}
	stream_stop(d, io, *req);
	snprintf(err->text, sizeof(err->text), stopping ? "stopped while starting stream" : "producer did not take go word");
	return -1;
}

static void write_file(const char *path, const char *text)
{
	char tmp[PATH_MAX];
	FILE *f;
	int n;

	if (!path)
		return;
	n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	if (n < 0 || (size_t)n >= sizeof(tmp))
		return;
	f = fopen(tmp, "w");
	if (!f)
		return;
	int werr = (fputs(text, f) == EOF) || ferror(f);
	int cerr = fclose(f);

	if (werr || cerr != 0) {
		unlink(tmp);
		return;
	}
	rename(tmp, path);
}

static void write_status(struct app_ctx *app)
{
	if (!app->o->status)
		return;
	char *buf = malloc(131072);

	if (!buf)
		return;
	build_status_json(app, buf, 131072);
	write_file(app->o->status, buf);
	free(buf);
}

static void publish_state(const struct options *o, double lo_hz, int filter_mhz, int up)
{
	char text[1664], boot[64] = "", fw_sha[RADIO_SHA256_HEX_LEN + 1] = "";
	struct timespec t;

	if (!o->state)
		return;
	if (!up) {
		unlink(o->state);
		return;
	}
	(void)radio_read_boot_id(NULL, boot, sizeof(boot));
	(void)radio_firmware_sha256(NULL, fw_sha);
	clock_gettime(CLOCK_BOOTTIME, &t);
	snprintf(text, sizeof(text),
		 "{\"boot_id\": \"%s\", \"loaded\": true, \"firmware_sha256\": \"%s\", \"tx\": false, "
		 "\"band\": 0, \"lo_lock\": {}, \"bands\": {"
		 "\"0\": {\"lo_hz\": %.0f, \"sample_rate\": %.0f, \"capture_rate\": %.0f}, "
		 "\"1\": {\"lo_hz\": 5250000000, \"sample_rate\": 320000000, \"capture_rate\": 320000000}, "
		 "\"2\": {\"lo_hz\": 6105000000, \"sample_rate\": 320000000, \"capture_rate\": 320000000}}, "
		 "\"bands_ready\": [0, 1, 2], \"packing\": null, \"link_mbps\": null, \"packing_manual\": null, "
		 "\"filter_follows_rate\": true, \"rf\": {"
		 "\"0\": {\"lo_hz\": %.0f, \"agc\": %s, \"lna\": null, \"lpf\": null, \"filter_mhz\": %d}, "
		 "\"1\": {\"lo_hz\": 5250000000, \"agc\": true, \"lna\": null, \"lpf\": null, \"filter_mhz\": 320}, "
		 "\"2\": {\"lo_hz\": 6105000000, \"agc\": true, \"lna\": null, \"lpf\": null, \"filter_mhz\": 320}}, "
		 "\"synth_locked\": [true, true, true], \"session\": \"esb\", "
		 "\"busy\": \"sniffing nRF24/ESB on the unit (w1700k-esb stop frees the radio)\", "
		 "\"busy_since\": %.2f}",
		 boot, fw_sha, lo_hz, o->pipe.fs, o->pipe.fs, lo_hz,
		 o->gain_mode == GAIN_AGC ? "true" : "false", filter_mhz,
		 (double)t.tv_sec + (double)t.tv_nsec / 1e9);
	write_file(o->state, text);
}

static int dev_acquire_host(void *ctx)
{
	struct device *d = ctx;

	return (ioctl(d->fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0 && errno != EBUSY) ? -1 : 0;
}

static int read_eeprom(const char *path, uint8_t *image)
{
	uint8_t *file = malloc(16384);
	FILE *f;
	size_t n;

	if (!file)
		return -1;
	f = fopen(path, "rb");
	n = f ? fread(file, 1, 16384, f) : 0;
	if (f)
		fclose(f);
	if ((n != 16384 && n != RADIO_EEPROM_BYTES) || file[0] != 0x90 || file[1] != 0x79) {
		free(file);
		return -1;
	}
	for (size_t i = RADIO_EEPROM_BYTES; i < n; i++) {
		if (file[i] != 0x00 && file[i] != 0xff) {
			free(file);
			return -1;
		}
	}
	memcpy(image, file, RADIO_EEPROM_BYTES);
	free(file);
	return 0;
}

static int session(struct app_ctx *app)
{
	struct options *o = app->o;
	struct device *d = app->dev;
	const struct radio_io io = { .ctl = dev_ctl, .nap = dev_nap, .ctx = d };
	struct radio_err err = { "" };
	struct radio_warm_opts wopts = {
		.state_path = o->state,
		.session = "esb",
		.force_cold = o->cold,
		.acquire_host = dev_acquire_host,
		.hook_ctx = d,
	};
	struct radio_warm_info winfo;
	struct esb_pipe *p = NULL;
	uint8_t *eeprom = NULL;
	uint32_t req = 0;
	struct esb_gain_rung r_top = esb_gain_ladder_rung(0);
	int rung = 0, streaming = 0, again = 1, radio_healthy = 0;
	int per_chain_gain = o->pipe.dual_rx ? 1 : 0;

	pthread_mutex_lock(&app->lock);
	if (app->focus.active) {
		if (app->focus_saved.valid && app->focus_saved.rate_msps > 0)
			o->pipe.fs = (double)app->focus_saved.rate_msps * 1e6;
		focus_unlock_locked(app);
	}
	esb_band_ctrl_init(&app->band, o->band_mode, o->pipe.lo_hz, o->filter_mhz,
			   o->adaptive_filter, o->sweep_dwell_ms);
	esb_gain_ctrl_init(&app->gain, per_chain_gain ? ESB_GAIN_CHAINS : 1);
	app->per_chain_gain = per_chain_gain;
	double cur_lo_hz = app->band.active_lo_hz;
	int cur_filter_mhz = app->band.active_filter_mhz;
	struct radio_plan plan = {
		.lo_hz = (uint64_t)llround(cur_lo_hz),
		.bw = o->pipe.fs == 160e6 ? 2 : o->pipe.fs == 80e6 ? 1 : 0,
		.filter_mhz = (uint32_t)cur_filter_mhz,
		.lna = o->gain_mode == GAIN_AGC ? -1 : o->gain_mode == GAIN_AUTO ? r_top.lna : o->lna,
		.lpf = o->gain_mode == GAIN_AUTO ? r_top.lpf : o->lpf,
	};
	int init_gm = o->gain_mode, init_lna = o->lna, init_lpf = o->lpf;
	struct esb_pipe_cfg cfg = o->pipe;

	cfg.lo_hz = cur_lo_hz;
	cfg.band_ch_min = app->band.active_ch_min;
	cfg.band_ch_max = app->band.active_ch_max;
	cfg.band_ch_strict = app->band.active_ch_strict;

	snprintf(app->state, sizeof(app->state), "loading");
	app->error[0] = '\0';
	app->rung = rung;
	app->pending_filter = 0;
	app->pending_lo = 0;
	app->pending_rate = 0;
	app->pending_trim31 = 0;
	app->pending_open_db = 0;
	pthread_mutex_unlock(&app->lock);
	write_status(app);

	dev_unmap(d);
	if (radio_try_warm(&io, &plan, &wopts, &winfo, &err) != 0) {
		if (winfo.reason != RADIO_WARM_NO_STATE)
			say("warm handoff skipped (%s); using cold bring-up", winfo.detail);
		radio_warm_invalidate(&wopts);
		err.text[0] = '\0';
		if (system(o->load)) {
			set_error(app, "firmware load failed (%s)", o->load);
			return 1;
		}
		eeprom = malloc(RADIO_EEPROM_BYTES);
		if (!eeprom) {
			set_error(app, "out of memory for EEPROM buffer");
			return 1;
		}
		if (read_eeprom(o->eeprom, eeprom)) {
			set_error(app, "%s is not a valid calibration EEPROM", o->eeprom);
			free(eeprom);
			return 1;
		}
		if (ioctl(d->fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0 && errno != EBUSY) {
			set_error(app, "host ownership: %s", strerror(errno));
			free(eeprom);
			return 1;
		}
		if (radio_bring_up(&io, &plan, eeprom, &err)) {
			set_error(app, "%s", err.text);
			free(eeprom);
			return 1;
		}
		free(eeprom);
		eeprom = NULL;
	}
	if (dev_map(d)) {
		radio_warm_invalidate(&wopts);
		set_error(app, "cannot map ring");
		return 1;
	}
	radio_healthy = 1;
	d->view.dual_rx = cfg.dual_rx ? 1 : 0;

	if (d->view.n_slices > d->view.slots + 64) {
		double keeps = 0.8 * (double)(d->view.n_slices - d->view.slots - 64) *
			       (double)esb_ring_slice_samples(&d->view) / cfg.fs;

		if (!o->drop_given || cfg.drop_s > keeps)
			cfg.drop_s = keeps;
	}

	p = esb_pipe_new(&cfg, &d->view, emit_pcap, emit_event, app->sink);
	if (!p) {
		set_error(app, "no memory for pipeline");
		return 1;
	}
	if (init_gm == GAIN_AGC)
		esb_pipe_gain(p, 0, ESB_GAIN_UNKNOWN);
	else if (init_gm == GAIN_FIXED)
		esb_pipe_gain(p, 0, esb_gain_fixed_less_db(init_lna, init_lpf));
	pthread_mutex_lock(&app->lock);
	app->pipe = p;
	if (app->focus.active) {
		esb_pipe_set_focus(p, &app->focus);
		esb_pipe_set_open_db(p, app->focus_plan.open_db);
	}
	pthread_mutex_unlock(&app->lock);

	int cur_rate_msps = (int)lrint(cfg.fs / 1e6);
	uint64_t last_focus_hits = 0;

	while (!stopping) {
		const uint64_t settle_slices = (uint64_t)ceil(0.0015 * cfg.fs / (double)esb_ring_slice_samples(&d->view));
		int reconfig_rate = 0;
		int next_rate_msps = cur_rate_msps;
		double next_lo_hz = cur_lo_hz;
		int next_filter_mhz = cur_filter_mhz;
		int next_trim31 = 0;
		int next_cmin = cfg.band_ch_min, next_cmax = cfg.band_ch_max, next_cstr = cfg.band_ch_strict;
		float next_open_db = cfg.open_db;
		uint64_t from = esb_ring_completed(&d->view);

		if (stream_start(d, &io, &req, &err)) {
			set_error(app, "%s", err.text);
			break;
		}
		streaming = 1;
		{
			const uint64_t come = esb_ring_completed(&d->view) - from;
			const double since = (double)come * (double)esb_ring_slice_samples(&d->view) / cfg.fs;

			if (esb_pipe_start(p, from, wall_ns() - (since < 15.0 ? (uint64_t)llround(since * 1e9) : 0))) {
				set_error(app, "cannot start pipeline threads");
				break;
			}
		}
		locator_stream(p);
		publish_state(o, cur_lo_hz, cur_filter_mhz, 1);
		pthread_mutex_lock(&app->lock);
		snprintf(app->state, sizeof(app->state), "sniffing");
		app->error[0] = '\0';
		pthread_mutex_unlock(&app->lock);
		esb_pipe_set_emit_events(p, esb_http_has_clients(app->sink->http));

		uint64_t last_tick_ns = mono_ns();
		int win_ms = 0, win_peak = 0, win_clips = 0, win_oob_clips = 0, win_hots = 0;
		int g_ms = 0;
		int g_peak[ESB_GAIN_CHAINS] = { 0, 0 };
		int g_clips[ESB_GAIN_CHAINS] = { 0, 0 };
		int g_hots[ESB_GAIN_CHAINS] = { 0, 0 };

		while (!stopping && !atomic_load(&d->done)) {
			usleep(50000);
			uint64_t now = mono_ns();
			int dt_ms = (int)((now - last_tick_ns) / 1000000ull);

			if (dt_ms < 1)
				dt_ms = 50;
			else if (dt_ms > 1000)
				dt_ms = 1000;
			last_tick_ns = now;
			win_ms += dt_ms;
			g_ms += dt_ms;

			esb_pipe_set_emit_events(p, esb_http_has_clients(app->sink->http));
			int t_peak = esb_pipe_take_peak(p);
			int t_clips = esb_pipe_take_clips(p);
			int t_oob = esb_pipe_take_oob_clips(p);
			int t_hots = esb_pipe_take_hots(p);

			if (t_peak > win_peak)
				win_peak = t_peak;
			win_clips += t_clips;
			win_oob_clips += t_oob;
			win_hots += t_hots;

			for (int ch = 0; ch < ESB_GAIN_CHAINS; ch++) {
				int c_pk = 0, c_cl = 0, c_ht = 0;

				esb_pipe_take_chain_metrics(p, ch, &c_pk, &c_cl, &c_ht);
				if (c_pk > g_peak[ch])
					g_peak[ch] = c_pk;
				g_clips[ch] += c_cl;
				g_hots[ch] += c_ht;
			}

			int is_clip_win = (win_ms >= 1000);
			int is_gain_tick = (g_ms >= ESB_GAIN_TICK_MS);
			int f_trk = 0;
			uint64_t f_lo = 0, f_hi = 0;

			esb_pipe_follow_state(p, &f_trk, &f_lo, &f_hi);

			struct esb_band_sample bsamp = {
				.dt_ms = dt_ms,
				.clip_window_ms = is_clip_win ? win_ms : 0,
				.peak = win_peak,
				.clips = win_clips,
				.oob_clips = win_oob_clips,
				.hots = win_hots,
				.rung = rung,
				.follow_tracking = f_trk,
				.follow_lo = f_lo,
				.follow_hi = f_hi,
			};
			struct esb_band_action bact = { 0 };
			struct esb_gain_action gact = { 0 };
			struct esb_pipe_stats pst_focus = { 0 };
			int do_auto_gain = 0;
			int focus_wd_tripped = 0;

			esb_pipe_stats(p, &pst_focus);

			pthread_mutex_lock(&app->lock);
			if (t_oob > 0)
				app->oob_clips_total += (uint64_t)t_oob;

			/* Focus Mode: watchdog + 1 Hz dynamic channel-span refresh while locked. */
			if (app->focus.active) {
				int got_hit = pst_focus.focus_target_hits > last_focus_hits ? 1 : 0;

				last_focus_hits = pst_focus.focus_target_hits;
				if (esb_focus_watchdog_step(&app->focus_wd, dt_ms, got_hit)) {
					focus_unlock_locked(app);
					focus_wd_tripped = 1;
				} else if (is_clip_win && (app->focus.mode == ESB_FOCUS_AUTO ||
							   app->focus.mode == ESB_FOCUS_NARROW)) {
					uint64_t ch_lo = 0, ch_hi = 0;
					int rbps = 0, plen = -1;
					enum esb_kind kind = ESB_ENHANCED;
					int m = esb_pipe_focus_target_info(p, app->focus.addr, app->focus.addr_len,
									   app->focus.prefix_bits, &ch_lo, &ch_hi,
									   &rbps, &kind, &plen);

					if (m > 0 && (ch_lo != app->focus.ch_lo || ch_hi != app->focus.ch_hi)) {
						struct esb_focus_plan new_plan;

						app->focus.ch_lo = ch_lo;
						app->focus.ch_hi = ch_hi;
						app->focus.rate_bps = rbps;
						app->focus.kind = kind;
						app->focus.have_kind = 1;
						app->focus.payload_len = plen;
						esb_focus_select_plan(app->focus.mode, ch_lo, ch_hi,
								      cur_lo_hz, cur_filter_mhz, &new_plan);
						if (new_plan.profile != app->focus_plan.profile ||
						    new_plan.rate_msps != app->focus_plan.rate_msps ||
						    new_plan.filter_mhz != app->focus_plan.filter_mhz ||
						    fabs(new_plan.lo_hz - app->focus_plan.lo_hz) > 1e5) {
							focus_apply_plan_locked(app, &new_plan);
						} else {
							app->focus_plan = new_plan;
							esb_pipe_set_focus(p, &app->focus);
						}
					}
				}
			} else {
				last_focus_hits = pst_focus.focus_target_hits;
			}

			int do_gain = app->pending_gain_change;
			int cur_gm = app->o->gain_mode;
			int gm = app->req_gain_mode, rlna = app->req_lna, rlpf = app->req_lpf;
			int do_filter = app->pending_filter, rf_mhz = app->req_filter_mhz;
			int do_trim31 = app->pending_trim31, trim31_on = app->req_trim31;
			int do_lo = app->pending_lo;
			double new_lo = app->req_lo_hz;
			int new_cmin = app->req_ch_min, new_cmax = app->req_ch_max, new_cstr = app->req_ch_strict;
			int do_rate = app->pending_rate;
			int req_rate = app->req_rate_msps;
			int do_odb = app->pending_open_db;
			float new_odb = app->req_open_db;
			int focus_is_active = app->focus.active;

			app->pending_gain_change = 0;
			app->pending_filter = 0;
			app->pending_trim31 = 0;
			app->pending_lo = 0;
			app->pending_rate = 0;
			app->pending_open_db = 0;

			if (!focus_is_active) {
				esb_band_ctrl_step(&app->band, &bsamp, &bact);
				if (bact.hold_gain)
					esb_gain_ctrl_hold(&app->gain, 1000);
				if (bact.set_filter) {
					do_filter = 1;
					rf_mhz = bact.filter_mhz;
				}
				if (bact.set_lo) {
					do_lo = 1;
					new_lo = bact.lo_hz;
					new_cmin = bact.ch_min;
					new_cmax = bact.ch_max;
					new_cstr = bact.ch_strict;
				}
			}
			if (!do_gain && cur_gm == GAIN_AUTO && is_gain_tick) {
				struct esb_gain_sample gsamp = {
					.dt_ms = g_ms,
					.peak = { g_peak[0], g_peak[1] },
					.clips = { g_clips[0], g_clips[1] },
					.hots = { g_hots[0], g_hots[1] },
					.hold = bact.hold_gain ? 1 : 0,
				};

				esb_gain_ctrl_step(&app->gain, &gsamp, &gact);
				do_auto_gain = gact.any_changed;
			}
			pthread_mutex_unlock(&app->lock);

			if (focus_wd_tripped)
				say("focus watchdog: target silent > %ds; restored wideband capture",
				    app->focus_timeout_ms / 1000);

			/* Sample-rate change (40/80/160 Msps) requires stopping the stream & rebuilding pipe. */
			if (do_rate && (req_rate == 40 || req_rate == 80 || req_rate == 160) &&
			    req_rate != cur_rate_msps) {
				reconfig_rate = 1;
				next_rate_msps = req_rate;
				next_lo_hz = do_lo ? new_lo : cur_lo_hz;
				next_filter_mhz = do_filter ? rf_mhz : cur_filter_mhz;
				next_trim31 = do_trim31 ? trim31_on : 0;
				next_cmin = do_lo ? new_cmin : cfg.band_ch_min;
				next_cmax = do_lo ? new_cmax : cfg.band_ch_max;
				next_cstr = do_lo ? new_cstr : cfg.band_ch_strict;
				next_open_db = do_odb ? new_odb : cfg.open_db;
				break;
			}

			if (do_odb)
				esb_pipe_set_open_db(p, new_odb);
			if (do_filter) {
				if (radio_rf(&io, MT7996_PROBE_CTL_RF_FILTER, 0, (uint32_t)rf_mhz, 0, NULL, &err) < 0)
					say("filter %d MHz failed: %s", rf_mhz, err.text);
				else
					cur_filter_mhz = rf_mhz;
			}
			if (do_trim31 && trim31_on && cur_filter_mhz == 20) {
				if (radio_rf(&io, MT7996_PROBE_CTL_RF_TRIM, 0, 31u, 0, NULL, &err) < 0)
					say("RF_TRIM=31 unsupported/failed (%s); keeping standard 20 MHz filter", err.text);
			}
			if (do_lo) {
				uint64_t lo_u64 = (uint64_t)llround(new_lo);
				int trc = radio_rf(&io, MT7996_PROBE_CTL_RF_TUNE, 0,
						   (uint32_t)lo_u64, (uint32_t)(lo_u64 >> 32), NULL, &err);

				if (trc < 0) {
					say("retune %.1f MHz failed: %s", new_lo * 1e-6, err.text);
				} else if (trc > 0) {
					say("retune %.1f MHz synth not in lock (%#x)", new_lo * 1e-6, (unsigned)trc);
				} else {
					uint64_t after_seq = esb_ring_completed(&d->view) + settle_slices;

					esb_pipe_set_lo(p, new_lo, new_cmin, new_cmax, new_cstr, after_seq);
					cur_lo_hz = new_lo;
				}
			}
			if (do_gain) {
				if (gm == GAIN_AGC) {
					if (!radio_gain(&io, -1, 0, &err))
						esb_pipe_gain(p, esb_pipe_newest(p), ESB_GAIN_UNKNOWN);
					else
						say("gain agc failed: %s", err.text);
				} else if (gm == GAIN_FIXED) {
					if (!radio_gain(&io, rlna, rlpf, &err))
						esb_pipe_gain(p, esb_pipe_newest(p), esb_gain_fixed_less_db(rlna, rlpf));
					else
						say("gain %d,%d failed: %s", rlna, rlpf, err.text);
				} else {
					if (!radio_gain(&io, r_top.lna, r_top.lpf, &err)) {
						pthread_mutex_lock(&app->lock);
						esb_gain_ctrl_reset(&app->gain);
						rung = 0;
						pthread_mutex_unlock(&app->lock);
						esb_pipe_gain(p, esb_pipe_newest(p), r_top.less_db);
					} else {
						say("gain auto failed: %s", err.text);
					}
				}
			} else if (do_auto_gain) {
				int applied = 0;

				if (per_chain_gain && cfg.dual_rx) {
					int chain_ok = 1;

					for (int ch = 0; ch < ESB_GAIN_CHAINS; ch++) {
						if (!gact.changed[ch])
							continue;
						if (radio_gain_chain(&io, 0, (uint32_t)ch, gact.lna[ch],
								     gact.lpf[ch], &err) != 0) {
							chain_ok = 0;
							break;
						}
					}
					if (chain_ok) {
						applied = 1;
					} else {
						/* Graceful fallback to global radio_gain() on legacy WM firmware. */
						say("per-chain gain unsupported (%s); falling back to global gain",
						    err.text);
						per_chain_gain = 0;
						pthread_mutex_lock(&app->lock);
						esb_gain_ctrl_set_chains(&app->gain, 1);
						app->per_chain_gain = 0;
						int mr = esb_gain_ctrl_max_rung(&app->gain);
						pthread_mutex_unlock(&app->lock);
						struct esb_gain_rung gr = esb_gain_ladder_rung(mr);

						if (!radio_gain(&io, gr.lna, gr.lpf, &err)) {
							gact.eff_less_db = gr.less_db;
							applied = 1;
						}
					}
				} else {
					if (!radio_gain(&io, gact.lna[0], gact.lpf[0], &err))
						applied = 1;
				}
				if (applied)
					esb_pipe_gain(p, esb_pipe_newest(p), gact.eff_less_db);
			}
			if (is_gain_tick) {
				g_ms = 0;
				for (int ch = 0; ch < ESB_GAIN_CHAINS; ch++) {
					g_peak[ch] = 0;
					g_clips[ch] = 0;
					g_hots[ch] = 0;
				}
			}
			if (is_clip_win) {
				win_ms = 0;
				win_peak = 0;
				win_clips = 0;
				win_oob_clips = 0;
				win_hots = 0;
			}
			pthread_mutex_lock(&app->lock);
			rung = esb_gain_ctrl_max_rung(&app->gain);
			app->rung = rung;
			pthread_mutex_unlock(&app->lock);
			if (is_clip_win || do_filter || do_lo || do_gain || do_auto_gain || focus_wd_tripped)
				write_status(app);
			if (do_filter || do_lo || do_gain || focus_wd_tripped)
				publish_state(o, cur_lo_hz, cur_filter_mhz, 1);
		}
		locator_stream(NULL);
		esb_pipe_stop(p);
		if (!stream_stop(d, &io, req))
			radio_healthy = 0;
		streaming = 0;
		if (stopping) {
			again = 0;
			break;
		}
		if (radio_wait_running(&io, 1000, &err)) {
			set_error(app, "%s", err.text);
			break;
		}
		if (reconfig_rate) {
			uint32_t bw = next_rate_msps == 160 ? 2u : next_rate_msps == 80 ? 1u : 0u;
			uint64_t lo_u64 = (uint64_t)llround(next_lo_hz);

			say("focus RF reconfigure: %d Msps, LO %.1f MHz, filter %d MHz%s",
			    next_rate_msps, next_lo_hz * 1e-6, next_filter_mhz,
			    next_trim31 ? " (trim=31)" : "");
			if (radio_cmd(&io, "rate", RADIO_OP_RATE, 0, bw, 0, 0, 5000, &err) ||
			    radio_cmd(&io, "capture", RADIO_OP_CAPTURE, 0, bw, 0, 0, 5000, &err) ||
			    radio_rf(&io, MT7996_PROBE_CTL_RF_FILTER, 0, (uint32_t)next_filter_mhz, 0, NULL, &err) < 0 ||
			    radio_rf(&io, MT7996_PROBE_CTL_RF_TUNE, 0, (uint32_t)lo_u64, (uint32_t)(lo_u64 >> 32), NULL, &err) != 0) {
				set_error(app, "focus reconfigure failed: %s", err.text);
				break;
			}
			if (next_trim31 && next_filter_mhz == 20) {
				if (radio_rf(&io, MT7996_PROBE_CTL_RF_TRIM, 0, 31u, 0, NULL, &err) < 0)
					say("RF_TRIM=31 unsupported (%s); keeping calibrated 20 MHz filter", err.text);
			}
			pthread_mutex_lock(&app->lock);
			cfg.include_payload = o->pipe.include_payload;
			cfg.scan = o->pipe.scan;
			int re_gm = o->gain_mode;
			int re_lna = o->lna;
			int re_lpf = o->lpf;
			float re_auto_less_db = esb_gain_ladder_rung(esb_gain_ctrl_max_rung(&app->gain)).less_db;
			pthread_mutex_unlock(&app->lock);

			cfg.fs = (double)next_rate_msps * 1e6;
			cfg.lo_hz = next_lo_hz;
			cfg.band_ch_min = next_cmin;
			cfg.band_ch_max = next_cmax;
			cfg.band_ch_strict = next_cstr;
			cfg.open_db = next_open_db;
			if (d->view.n_slices > d->view.slots + 64) {
				double keeps = 0.8 * (double)(d->view.n_slices - d->view.slots - 64) *
					       (double)esb_ring_slice_samples(&d->view) / cfg.fs;

				if (!o->drop_given || cfg.drop_s > keeps)
					cfg.drop_s = keeps;
			}
			struct esb_pipe *new_p = esb_pipe_new(&cfg, &d->view, emit_pcap, emit_event, app->sink);

			if (!new_p) {
				set_error(app, "no memory for reconfigured pipeline");
				break;
			}
			if (re_gm == GAIN_AGC)
				esb_pipe_gain(new_p, 0, ESB_GAIN_UNKNOWN);
			else if (re_gm == GAIN_FIXED)
				esb_pipe_gain(new_p, 0, esb_gain_fixed_less_db(re_lna, re_lpf));
			else
				esb_pipe_gain(new_p, 0, re_auto_less_db);
			esb_pipe_copy_devices_from(new_p, p);
			pthread_mutex_lock(&app->lock);
			o->pipe.fs = cfg.fs;
			app->pipe = new_p;
			esb_pipe_set_focus(new_p, &app->focus);
			pthread_mutex_unlock(&app->lock);
			esb_pipe_free(p);
			p = new_p;
			last_focus_hits = 0;
			cur_rate_msps = next_rate_msps;
			cur_lo_hz = next_lo_hz;
			cur_filter_mhz = next_filter_mhz;
			write_status(app);
			continue;
		}
		say("stream ended (pump %d); restarting", d->rc);
	}

	if (stopping)
		again = 0;
	if (streaming) {
		locator_stream(NULL);
		esb_pipe_stop(p);
		if (!stream_stop(d, &io, req))
			radio_healthy = 0;
	}
	pthread_mutex_lock(&app->lock);
	app->pipe = NULL;
	pthread_mutex_unlock(&app->lock);
	esb_pipe_free(p);
	publish_state(o, cur_lo_hz, cur_filter_mhz, 0);
	{
		int had_err;

		pthread_mutex_lock(&app->lock);
		had_err = app->error[0] != '\0';
		pthread_mutex_unlock(&app->lock);
		if (again == 0 && radio_healthy && !had_err)
			radio_warm_mark(&wopts, 1);
		else
			radio_warm_invalidate(&wopts);
	}
	dev_unmap(d);
	return again;
}

static int start_servers(struct options *o, struct sink *sink, struct app_ctx *app)
{
	uint8_t preamble[ESB_CAP_PREAMBLE_LEN];

	esb_cap_preamble(preamble);
	if (o->pcap_port >= 0) {
		sink->pcap_srv = server_new(o->listen, o->pcap_port, preamble, sizeof(preamble), PCAP_RING_BYTES);
		if (!sink->pcap_srv || (o->pcap_unix && server_add_unix(sink->pcap_srv, o->pcap_unix)) ||
		    server_start(sink->pcap_srv)) {
			say("cannot serve PCAP on %s:%d", o->listen, o->pcap_port);
			return -1;
		}
	}
	sink->http = esb_http_new(o->listen, o->http_port, HTTP_RING_BYTES,
				  on_http_status, on_http_devices, on_http_control, app);
	if (!sink->http || esb_http_start(sink->http)) {
		say("cannot serve HTTP on %s:%d", o->listen, o->http_port);
		return -1;
	}
	return 0;
}

static void stop_servers(struct sink *sink, int flush_ms)
{
	/* Stop HTTP before PCAP so HTTP status callbacks never dereference a freed pcap_srv. */
	if (sink->http) {
		esb_http_stop(sink->http, flush_ms);
		sink->http = NULL;
	}
	if (sink->pcap_srv) {
		server_stop(sink->pcap_srv, flush_ms);
		sink->pcap_srv = NULL;
	}
}

int main(int argc, char **argv)
{
	struct options o = {
		.device = "/dev/w1700k-sdr",
		.listen = "10.77.0.1",
		.pcap_port = ESB_DEFAULT_PCAP_PORT,
		.http_port = ESB_DEFAULT_HTTP_PORT,
		.band_mode = ESB_BAND_WIDE,
		.adaptive_filter = 1,
		.sweep_dwell_ms = ESB_SWEEP_DWELL_DEFAULT_MS,
		.load = "/usr/sbin/w1700k-sniffer load",
		.eeprom = "/run/w1700k-sniffer/eeprom.bin",
		.pump_cpu = -1,
		.gps_baud = 921600,
		.pipe = {
			.fs = ESB_DEFAULT_FS,
			.lo_hz = ESB_DEFAULT_LO_HZ,
			.workers = 2,
			.pump_cpu = -1,
			.dual_rx = 1,
			.follow = 1,
			.rate_mask = ESB_RATE_MASK_ALL,
			.include_payload = 1,
			.have_noise = 1,
			.noise_dbm = -95.0f,
			.open_db = 10.0f,
			.strong_db = 14.0f,
			.max_burst_us = 3200.0,
			.drop_s = 1e9,
		},
	};
	esb_scan_cfg_default(&o.pipe.scan);
	esb_track_cfg_default(&o.pipe.track);

	struct sigaction sa = { .sa_handler = on_signal };
	struct sink sink = { 0 };
	struct device dev = { .fd = -1, .cpu = -1 };
	struct app_ctx app = { .o = &o, .sink = &sink, .dev = &dev, .state = "starting" };
	int wait_s = 5, rc = 0;

	if (parse(argc, argv, &o))
		return usage();
	esb_band_ctrl_init(&app.band, o.band_mode, o.pipe.lo_hz, o.filter_mhz,
			   o.adaptive_filter, o.sweep_dwell_ms);
	esb_gain_ctrl_init(&app.gain, o.pipe.dual_rx ? ESB_GAIN_CHAINS : 1);
	app.per_chain_gain = o.pipe.dual_rx ? 1 : 0;
	app.focus.prefix_bits = 40;
	app.focus.mode = ESB_FOCUS_OFF;
	app.focus_plan.span_mhz = -1;
	app.focus_timeout_ms = ESB_FOCUS_WATCHDOG_DEFAULT_MS;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGUSR1, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);
	pthread_mutex_init(&sink.lock, NULL);
	pthread_mutex_init(&app.lock, NULL);
	locator.o = &o;

	if (o.gps_only) {
		char text[512];

		if (!o.gps || o.replay)
			return usage();
		if (pthread_create(&locator.thread, NULL, locator_main, &locator))
			return 1;
		locator.started = 1;
		while (!stopping) {
			sleep(1);
			locator_report(text, sizeof(text));
			puts(text);
			fflush(stdout);
			write_status(&app);
		}
		atomic_store(&locator.quit, 1);
		pthread_join(locator.thread, NULL);
		return 0;
	}

	if (o.write_path) {
		uint8_t preamble[ESB_CAP_PREAMBLE_LEN];

		esb_cap_preamble(preamble);
		sink.file_path = o.write_path;
		sink.file = fopen(o.write_path, "wbe");
		if (!sink.file) {
			say("%s: %s", o.write_path, strerror(errno));
			return 1;
		}
		if (fwrite(preamble, 1, sizeof(preamble), sink.file) != sizeof(preamble) ||
		    fflush(sink.file) == EOF) {
			say("%s: %s", o.write_path, strerror(errno));
			fclose(sink.file);
			return 1;
		}
	}

	if (o.replay) {
		if (o.serve_clients > 0) {
			struct esb_http_stats hs = { 0 };
			struct server_stats ps = { 0 };

			if (start_servers(&o, &sink, &app)) {
				stop_servers(&sink, 0);
				file_close(&sink);
				return 1;
			}
			for (int w = 0; w < 30000 && !stopping; w += 20) {
				if (sink.http)
					esb_http_stats(sink.http, &hs);
				if (sink.pcap_srv)
					server_stats(sink.pcap_srv, &ps);
				if (hs.sse_clients + ps.connected >= o.serve_clients)
					break;
				usleep(20000);
			}
		}
		rc = replay(&app);
		stop_servers(&sink, 2000);
		if (file_close(&sink))
			rc = 1;
		return rc;
	}

	if (start_servers(&o, &sink, &app)) {
		stop_servers(&sink, 0);
		file_close(&sink);
		return 1;
	}
	dev.cpu = o.pump_cpu;
	o.pipe.pump_cpu = o.pump_cpu;
	if (dev_open(&dev, o.device)) {
		stop_servers(&sink, 0);
		file_close(&sink);
		return 1;
	}
	if (o.gps && !pthread_create(&locator.thread, NULL, locator_main, &locator)) {
		pthread_mutex_lock(&locator.lock);
		locator.started = 1;
		pthread_mutex_unlock(&locator.lock);
	}

	while (!stopping && session(&app)) {
		char err_copy[256];

		pthread_mutex_lock(&app.lock);
		snprintf(err_copy, sizeof(err_copy), "%s", app.error);
		snprintf(app.state, sizeof(app.state), "waiting");
		pthread_mutex_unlock(&app.lock);
		say("%s; retry in %d s", err_copy, wait_s);
		write_status(&app);
		for (int i = 0; i < wait_s && !stopping; i++)
			sleep(1);
		wait_s = wait_s < 60 ? 2 * wait_s : 60;
	}
	if (locator.started) {
		atomic_store(&locator.quit, 1);
		pthread_join(locator.thread, NULL);
	}
	pthread_mutex_lock(&app.lock);
	snprintf(app.state, sizeof(app.state), "stopped");
	pthread_mutex_unlock(&app.lock);
	write_status(&app);
	stop_servers(&sink, 500);
	file_close(&sink);
	close(dev.fd);
	return 0;
}
