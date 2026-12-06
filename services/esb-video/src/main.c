// SPDX-License-Identifier: MIT
/*
 * CLI entry point for w1700k-esb-videod (Native C11 ESB 2.4 GHz Video Transmitter Monitor).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "esbv.h"

static atomic_int g_stop = 0;

static void on_signal(int sig)
{
	(void)sig;
	atomic_store(&g_stop, 1);
}

static void mkdir_parents(const char *path)
{
	char tmp[512];
	size_t n = strlen(path);

	if (n == 0 || n >= sizeof(tmp))
		return;
	memcpy(tmp, path, n + 1);
	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(tmp, 0755);
			*p = '/';
		}
	}
}

static void write_status_atomic(const char *path, struct esbv_server *srv)
{
	if (!path || !path[0])
		return;
	struct esbv_unit_status us;

	esbv_server_unit_status(srv, &us);
	struct esbv_sbuf b;

	esbv_sbuf_init(&b, 512);
	esbv_unit_status_to_json(&b, &us);
	esbv_sbuf_putc(&b, '\n');
	if (!b.data || b.oom) {
		esbv_sbuf_free(&b);
		return;
	}

	mkdir_parents(path);
	char tmp[540];
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);

	if (n > 0 && (size_t)n < sizeof(tmp)) {
		FILE *fp = fopen(tmp, "wb");

		if (fp) {
			size_t written = fwrite(b.data, 1, b.len, fp);
			int cerr = fclose(fp);

			if (written == b.len && cerr == 0) {
				if (rename(tmp, path) != 0)
					(void)unlink(tmp);
			} else {
				(void)unlink(tmp);
			}
		}
	}
	esbv_sbuf_free(&b);
}

struct pkt_bridge {
	struct esbv_server *srv;
};

static void on_source_packet(void *ctx, struct esbv_packet *pkt)
{
	struct pkt_bridge *br = ctx;

	if (br && br->srv)
		esbv_server_handle_packet(br->srv, pkt);
}

static int match_opt(const char *arg, const char *name, const char **val_out,
		     int *i, int argc, char **argv)
{
	const char *p = arg;

	if (p[0] != '-')
		return 0;
	p++;
	if (*p == '-')
		p++;
	size_t nlen = strlen(name);

	if (strncmp(p, name, nlen) != 0)
		return 0;
	if (p[nlen] == '=') {
		*val_out = p + nlen + 1;
		return 1;
	}
	if (p[nlen] == '\0') {
		if (*i + 1 >= argc)
			return -1;
		*val_out = argv[++(*i)];
		return 1;
	}
	return 0;
}

static void usage(void)
{
	fprintf(stderr,
		"Usage: w1700k-esb-videod [options]\n"
		"  -source ADDR          TCP host:port or unix:///path.sock (default 10.77.0.1:57014)\n"
		"  -listen ADDR          HTTP listen address (default :8080)\n"
		"  -pcap-file PATH       Optional local PCAP file to replay instead of -source\n"
		"  -web-dir DIR          Optional directory to serve SPA assets from disk\n"
		"  -status-file PATH     Optional JSON status file updated every second for Hub\n"
		"  -esb-control ADDR     Loopback/local w1700k-esbd HTTP control target (default 127.0.0.1:57015)\n"
		"  -min-payload N        Minimum payload bytes considered video-like (default 24)\n"
		"  -min-packets N        Minimum packets before classifying a device (default 5)\n"
		"  -min-confidence N     Minimum confidence score 0-100 for video TX (default 50)\n");
}

int main(int argc, char **argv)
{
	const char *source_addr = "10.77.0.1:57014";
	const char *listen_addr = ":8080";
	const char *pcap_file = "";
	const char *web_dir = "";
	const char *status_file = "";
	const char *esb_control = "";
	struct esbv_classifier_cfg cfg = esbv_classifier_default_cfg();

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		const char *val = NULL;
		int m;

		if (!strcmp(a, "-h") || !strcmp(a, "--help") || !strcmp(a, "-help")) {
			usage();
			return 0;
		}
		if ((m = match_opt(a, "source", &val, &i, argc, argv)) != 0) {
			if (m < 0) { usage(); return 2; }
			source_addr = val;
		} else if ((m = match_opt(a, "listen", &val, &i, argc, argv)) != 0) {
			if (m < 0) { usage(); return 2; }
			listen_addr = val;
		} else if ((m = match_opt(a, "pcap-file", &val, &i, argc, argv)) != 0) {
			if (m < 0) { usage(); return 2; }
			pcap_file = val;
		} else if ((m = match_opt(a, "web-dir", &val, &i, argc, argv)) != 0) {
			if (m < 0) { usage(); return 2; }
			web_dir = val;
		} else if ((m = match_opt(a, "status-file", &val, &i, argc, argv)) != 0) {
			if (m < 0) { usage(); return 2; }
			status_file = val;
		} else if ((m = match_opt(a, "esb-control", &val, &i, argc, argv)) != 0) {
			if (m < 0) { usage(); return 2; }
			esb_control = val;
		} else if ((m = match_opt(a, "min-payload", &val, &i, argc, argv)) != 0) {
			if (m < 0) { usage(); return 2; }
			cfg.min_payload_len = atoi(val);
		} else if ((m = match_opt(a, "min-packets", &val, &i, argc, argv)) != 0) {
			if (m < 0) { usage(); return 2; }
			cfg.min_packets = atoi(val);
		} else if ((m = match_opt(a, "min-confidence", &val, &i, argc, argv)) != 0) {
			if (m < 0) { usage(); return 2; }
			cfg.min_confidence = atoi(val);
		} else {
			fprintf(stderr, "w1700k-esb-videod: unknown option %s\n", a);
			usage();
			return 2;
		}
	}

	signal(SIGPIPE, SIG_IGN);
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	struct esbv_tracker *tracker = esbv_tracker_new(cfg);

	if (!tracker) {
		fprintf(stderr, "[main] tracker init failed\n");
		return 1;
	}

	struct pkt_bridge bridge = { .srv = NULL };
	struct esbv_source *source = esbv_source_new(source_addr, pcap_file,
						     on_source_packet, &bridge);
	if (!source) {
		fprintf(stderr, "[main] source init failed\n");
		esbv_tracker_free(tracker);
		return 1;
	}

	struct esbv_server *srv = esbv_server_new(tracker, source, listen_addr, web_dir);

	if (!srv) {
		fprintf(stderr, "[http] listen on %s failed: %s\n", listen_addr, strerror(errno));
		esbv_source_free(source);
		esbv_tracker_free(tracker);
		return 1;
	}
	if (esb_control[0] && esbv_server_set_esb_control(srv, esb_control) != 0) {
		fprintf(stderr, "[http] invalid or non-loopback -esb-control target '%s'\n", esb_control);
		esbv_server_free(srv);
		esbv_source_free(source);
		esbv_tracker_free(tracker);
		return 2;
	}
	bridge.srv = srv;

	if (esbv_source_start(source) != 0) {
		fprintf(stderr, "[source] failed to start stream thread\n");
		esbv_server_free(srv);
		esbv_source_free(source);
		esbv_tracker_free(tracker);
		return 1;
	}

	if (status_file[0])
		write_status_atomic(status_file, srv);

	fprintf(stderr, "[http] listening on http://%s%s (port=%d, source=%s)\n",
		listen_addr[0] == ':' ? "localhost" : "", listen_addr,
		esbv_server_bound_port(srv),
		pcap_file[0] ? pcap_file : source_addr);

	uint64_t last_status_ms = esbv_mono_ms();

	while (!atomic_load(&g_stop)) {
		(void)esbv_server_poll(srv, 50);
		if (status_file[0]) {
			uint64_t now = esbv_mono_ms();

			if (now - last_status_ms >= 1000) {
				write_status_atomic(status_file, srv);
				last_status_ms = now;
			}
		}
	}

	fprintf(stderr, "[main] shutting down...\n");
	if (status_file[0])
		(void)unlink(status_file);
	esbv_source_stop(source);
	esbv_server_free(srv);
	esbv_source_free(source);
	esbv_tracker_free(tracker);
	return 0;
}
