// SPDX-License-Identifier: MIT
/* Unit tests for SigWatch GNSS Jamming/Spoofing fusion & Cross-Service Event Bus.
 * Build with: gcc -std=gnu11 -Os -Wall -Wextra -Werror -Wstack-usage=16384
 *             -fsanitize=address,undefined ... */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "sigwatch.h"
#include "event_emit.h"

static void test_gnss_parse(void)
{
	const char *sse =
		"{\"fix\":{\"valid\":true,\"dims\":3,\"lat\":37.000000,\"lon\":-122.000000,"
		"\"alt_msl\":120.5,\"utc_time\":\"12:34:56\",\"have_clock_off\":true,\"clock_off_ms\":42},"
		"\"rf\":{\"status\":\"clean\",\"aic\":1,"
		"\"agc\":{\"valid\":true,\"avg\":500,\"lna\":1,\"pga\":4,\"lock\":1},"
		"\"jam\":{\"scanning\":false,\"sweeps_done\":2,\"peak_db\":9.5,\"peak_mhz\":1575.420}},"
		"\"sats_summary\":{\"used\":8,\"tracked\":10,\"in_view\":14,\"max_snr\":43,"
		"\"by_const\":{\"GP\":[4,5],\"GL\":[2,3],\"GA\":[2,2],\"GB\":[0,0],\"GQ\":[0,0]}},"
		"\"sats\":[{\"c\":\"GP\",\"prn\":1,\"el\":45,\"az\":120,\"snr\":43,\"used\":true},"
		"{\"c\":\"GL\",\"prn\":65,\"el\":32,\"az\":210,\"snr\":39,\"used\":true}]}";
	struct sw_gnss_sample s;

	assert(sw_gnss_parse_sse_json(sse, 1000, &s) == 1);
	assert(s.fix_valid == 1 && s.fix_dims == 3);
	assert(fabs(s.lat - 37.0) < 1e-6 && fabs(s.lon - (-122.0)) < 1e-6);
	assert(fabs(s.alt_m - 120.5) < 1e-3);
	assert(s.utc_sec_of_day == 12 * 3600 + 34 * 60 + 56);
	assert(s.has_clock_off == 1 && s.clock_off_ms == 42);
	assert(strcmp(s.rf_status, "clean") == 0);
	assert(s.agc_valid == 1 && s.agc_avg == 500 && s.agc_lna == 1 && s.agc_pga == 4 && s.agc_lock == 1);
	assert(s.jam_sweeps_done == 2 && fabs(s.jam_peak_db - 9.5) < 1e-3);
	assert(s.sats_used == 8 && s.sats_tracked == 10 && s.max_snr == 43);
	assert(s.n_const_active == 3);
	assert(s.n_sats == 2 && fabs(s.mean_cn0 - 41.0) < 1e-3);

	/* Malformed JSON must fail cleanly */
	assert(sw_gnss_parse_sse_json("", 1000, &s) == 0);
	assert(sw_gnss_parse_sse_json("not json", 1000, &s) == 0);
	assert(sw_gnss_parse_sse_json("{}", 1000, &s) == 0);
}

static struct sw_gnss_sample make_clean_sample(uint64_t ts_ms)
{
	struct sw_gnss_sample s;

	memset(&s, 0, sizeof(s));
	s.ts_ms = ts_ms;
	s.utc_sec_of_day = 36000 + (int)(ts_ms / 1000u);
	s.fix_valid = 1;
	s.fix_dims = 3;
	s.lat = 37.0;
	s.lon = -122.0;
	s.alt_m = 50.0;
	snprintf(s.rf_status, sizeof(s.rf_status), "clean");
	s.agc_valid = 1;
	s.has_agc_db = 1;
	s.agc_db = 48.0;
	s.agc_lna = 1;
	s.agc_pga = 4;
	s.agc_lock = 1;
	s.sats_used = 8;
	s.sats_tracked = 10;
	s.max_snr = 44;
	s.n_const_active = 3;
	s.mean_cn0 = 40.0;
	return s;
}

static void test_gnss_jam_agc_and_hysteresis(void)
{
	struct sw_engine *e = calloc(1, sizeof(*e));

	assert(e != NULL);
	sw_engine_init(e, NULL);

	/* 5 clean warmup ticks */
	for (uint64_t t = 1000; t <= 5000; t += 1000) {
		struct sw_gnss_sample s = make_clean_sample(t);

		sw_engine_on_gnss(e, &s);
	}
	assert(e->st.gnss_jam_events == 0);
	assert(e->threat_score == 0);

	/* Single-tick glitch (-12 dB) must NOT trigger jamming */
	struct sw_gnss_sample glitch = make_clean_sample(6000);

	glitch.agc_db = 36.0;
	sw_engine_on_gnss(e, &glitch);
	assert(e->st.gnss_jam_events == 0);

	/* Recovery resets streak */
	struct sw_gnss_sample rec = make_clean_sample(7000);

	sw_engine_on_gnss(e, &rec);
	assert(e->gnss.agc_drop_streak == 0);

	/* Sustained >8 dB drop for 3 ticks triggers SW_CAT_GNSS_JAM and freezes baseline */
	double base_before = e->gnss.agc_baseline_db;

	for (uint64_t t = 8000; t <= 10000; t += 1000) {
		struct sw_gnss_sample j = make_clean_sample(t);

		j.agc_db = 35.0;	/* -13 dB drop */
		sw_engine_on_gnss(e, &j);
	}
	assert(e->st.gnss_jam_events == 1);
	assert(e->st.cat_hits[SW_CAT_GNSS_JAM] == 1);
	assert(e->threat_score == 5);
	assert(e->gnss.jamming_active == 1);
	assert(fabs(e->gnss.agc_baseline_db - base_before) < 0.01);

	/* Cooldown suppresses duplicate alert within 30s */
	struct sw_gnss_sample j2 = make_clean_sample(15000);

	j2.agc_db = 35.0;
	sw_engine_on_gnss(e, &j2);
	assert(e->st.gnss_jam_events == 1);

	/* After 30s cooldown, persistent jamming re-alerts */
	struct sw_gnss_sample j3 = make_clean_sample(42000);

	j3.agc_db = 35.0;
	sw_engine_on_gnss(e, &j3);
	assert(e->st.gnss_jam_events == 2);

	sw_engine_destroy(e);
	free(e);
}

static void test_gnss_jam_cn0_and_scan(void)
{
	struct sw_engine *e = calloc(1, sizeof(*e));

	assert(e != NULL);
	sw_engine_init(e, NULL);

	for (uint64_t t = 1000; t <= 5000; t += 1000) {
		struct sw_gnss_sample s = make_clean_sample(t);

		sw_engine_on_gnss(e, &s);
	}
	/* Sustained C/N0 collapse (-16 dB-Hz) across 3 ticks */
	for (uint64_t t = 6000; t <= 8000; t += 1000) {
		struct sw_gnss_sample s = make_clean_sample(t);

		s.mean_cn0 = 24.0;
		s.sats_tracked = 4;
		sw_engine_on_gnss(e, &s);
	}
	assert(e->st.gnss_jam_events == 1);
	assert(e->gnss.jamming_active == 1);

	/* Jamming scan spike after cooldown */
	struct sw_gnss_sample scan = make_clean_sample(40000);

	snprintf(scan.rf_status, sizeof(scan.rf_status), "jamming");
	scan.jam_sweeps_done = 1;
	scan.jam_peak_db = 22.4;
	scan.jam_peak_mhz = 1575.420;
	sw_engine_on_gnss(e, &scan);
	assert(e->st.gnss_jam_events == 2);

	sw_engine_destroy(e);
	free(e);
}

static void test_gnss_spoof_kinematic_and_uniform(void)
{
	struct sw_engine *e = calloc(1, sizeof(*e));

	assert(e != NULL);
	sw_engine_init(e, NULL);

	/* Establish valid 3D fix at synthetic (37.0, -122.0) */
	struct sw_gnss_sample s1 = make_clean_sample(1000);

	sw_engine_on_gnss(e, &s1);
	assert(e->st.gnss_spoof_events == 0);
	assert(e->last_gps.valid == 1 && fabs(e->last_gps.lat - 37.0) < 1e-6);

	/* Normal vehicle motion (~22 m in 1s = 22 m/s) must NOT trigger */
	struct sw_gnss_sample s2 = make_clean_sample(2000);

	s2.lat = 37.0002;
	sw_engine_on_gnss(e, &s2);
	assert(e->st.gnss_spoof_events == 0);

	/* Impossible kinematic teleport (~5.5 km in 2s = ~2780 m/s > 300 m/s) */
	struct sw_gnss_sample sp = make_clean_sample(4000);

	sp.lat = 37.0502;
	sw_engine_on_gnss(e, &sp);
	assert(e->st.gnss_spoof_events == 1);
	assert(e->st.cat_hits[SW_CAT_GNSS_SPOOF] == 1);
	assert(e->threat_score == 5);
	/* Spoofed jump must NOT corrupt last_gps */
	assert(fabs(e->last_gps.lat - 37.0002) < 1e-6);

	/* Varied low-el C/N0 must NOT trigger uniform spoofing */
	struct sw_gnss_sample var = make_clean_sample(40000);

	var.lat = 37.0002;
	var.n_sats = 4;
	var.sats[0] = (struct sw_gnss_sat){ .el = 8,  .snr = 22, .used = 1 };
	var.sats[1] = (struct sw_gnss_sat){ .el = 12, .snr = 30, .used = 1 };
	var.sats[2] = (struct sw_gnss_sat){ .el = 15, .snr = 39, .used = 1 };
	var.sats[3] = (struct sw_gnss_sat){ .el = 19, .snr = 44, .used = 1 };
	sw_engine_on_gnss(e, &var);
	assert(e->st.gnss_spoof_events == 1);

	/* Uniform high C/N0 across 4 low-el sats + UTC time jump (+20s) MUST trigger */
	struct sw_gnss_sample uni = make_clean_sample(41000);

	uni.lat = 37.0002;
	uni.utc_sec_of_day = var.utc_sec_of_day + 20;
	uni.n_sats = 4;
	uni.sats[0] = (struct sw_gnss_sat){ .el = 7,  .snr = 43, .used = 1 };
	uni.sats[1] = (struct sw_gnss_sat){ .el = 11, .snr = 42, .used = 1 };
	uni.sats[2] = (struct sw_gnss_sat){ .el = 16, .snr = 43, .used = 1 };
	uni.sats[3] = (struct sw_gnss_sat){ .el = 19, .snr = 44, .used = 1 };
	sw_engine_on_gnss(e, &uni);
	assert(e->st.gnss_spoof_events == 2);

	sw_engine_destroy(e);
	free(e);
}

static void test_bus_validation_and_live_socket(void)
{
	struct sw_bus_event ev;
	const char *good =
		"{\"source\":\"droneid\",\"severity\":\"alert\",\"category\":\"DRONE_RID\","
		"\"title\":\"DJI OcuSync \\\"Test\\\"\",\"detail\":\"model=Mavic alt=50m\","
		"\"freq_mhz\":2440,\"rssi\":-62}";

	assert(sw_bus_parse_json(good, strlen(good), 1000, &ev) == 1);
	assert(strcmp(ev.source, "droneid") == 0);
	assert(strcmp(ev.severity, "alert") == 0);
	assert(strcmp(ev.category, "DRONE_RID") == 0);
	assert(ev.freq_mhz == 2440 && ev.rssi_dbm == -62);

	/* Strict allowlist rejections (including nested-object and duplicate-key bypass attempts) */
	const char *bad_src = "{\"source\":\"evil\",\"severity\":\"alert\",\"title\":\"x\"}";
	const char *bad_sev = "{\"source\":\"elrs\",\"severity\":\"critical\",\"title\":\"x\"}";
	const char *bad_cat = "{\"source\":\"elrs\",\"severity\":\"info\",\"category\":\"A;B\",\"title\":\"x\"}";
	const char *no_title = "{\"source\":\"esb\",\"severity\":\"info\",\"title\":\"\"}";
	const char *nested_bypass =
		"{\"x\":{\"source\":\"droneid\"},\"source\":\"rogue\",\"severity\":\"alert\",\"title\":\"spoof\"}";
	const char *dup_key_bypass =
		"{\"source\":\"droneid\",\"source\":\"rogue\",\"severity\":\"alert\",\"title\":\"spoof\"}";
	const char *garbage = "hello world";

	assert(sw_bus_parse_json(bad_src, strlen(bad_src), 1000, &ev) == 0);
	assert(sw_bus_parse_json(bad_sev, strlen(bad_sev), 1000, &ev) == 0);
	assert(sw_bus_parse_json(bad_cat, strlen(bad_cat), 1000, &ev) == 0);
	assert(sw_bus_parse_json(no_title, strlen(no_title), 1000, &ev) == 0);
	assert(sw_bus_parse_json(nested_bypass, strlen(nested_bypass), 1000, &ev) == 0);
	assert(sw_bus_parse_json(dup_key_bypass, strlen(dup_key_bypass), 1000, &ev) == 0);
	assert(sw_bus_parse_json(garbage, strlen(garbage), 1000, &ev) == 0);

	/* Escaped key-like text inside "detail" before real top-level keys must parse true values */
	const char *esc_detail =
		"{\"detail\":\"saw \\\"source\\\":\\\"rogue\\\" \\\"rssi\\\":-99\","
		"\"source\":\"esb\",\"severity\":\"info\",\"title\":\"Real\",\"rssi\":-55}";

	assert(sw_bus_parse_json(esc_detail, strlen(esc_detail), 1000, &ev) == 1);
	assert(strcmp(ev.source, "esb") == 0);
	assert(strcmp(ev.severity, "info") == 0);
	assert(strcmp(ev.title, "Real") == 0);
	assert(ev.rssi_dbm == -55);

	/* Live AF_UNIX SOCK_DGRAM end-to-end test via event_emit.h */
	char sock_path[96];

	snprintf(sock_path, sizeof(sock_path), "/tmp/sw-fusion-test-%ld.sock", (long)getpid());
	unlink(sock_path);

	struct sw_engine *e = calloc(1, sizeof(*e));

	assert(e != NULL);
	sw_engine_init(e, NULL);

	atomic_int stopping = 0;
	struct sw_bus_thread bt = { 0 };

	assert(sw_bus_start(&bt, e, sock_path, &stopping) == 0);

	/* Wait up to 1s for listener socket */
	for (int i = 0; i < 50 && !atomic_load(&e->bus_listening); i++) {
		struct timespec ts = { 0, 20000000L };

		nanosleep(&ts, NULL);
	}
	assert(atomic_load(&e->bus_listening) == 1);

	struct stat st;

	assert(stat(sock_path, &st) == 0);
	assert((st.st_mode & 0777) == 0600);

	w1700k_event_emit_to(sock_path, "droneid", "alert", "DRONE_RID",
			     "DJI OcuSync DroneID", "model=Mini alt=40m", 2437, -65);
	w1700k_event_emit_to(sock_path, "elrs", "caution", "RF_LINK",
			     "ExpressLRS Link Lock", "rate=F500 modem=flrc v3 ch=40", 2440, -58);
	w1700k_event_emit_to(sock_path, "radar", "caution", "MOTION",
			     "Wi-Fi CSI Motion", "score=82% vel=1.20m/s", 5180, -45);

	for (int i = 0; i < 50; i++) {
		pthread_mutex_lock(&e->lock);
		uint64_t cnt = e->st.bus_events;
		pthread_mutex_unlock(&e->lock);
		if (cnt >= 3)
			break;
		struct timespec ts = { 0, 20000000L };

		nanosleep(&ts, NULL);
	}

	pthread_mutex_lock(&e->lock);
	assert(e->st.bus_events == 3);
	assert(e->threat_score == 11);	/* 5 + 3 + 3 */
	assert(e->alert_count == 3);
	pthread_mutex_unlock(&e->lock);

	/* Verify unified /api/snapshot JSON includes status, gnss, alerts, sightings */
	char *snap = malloc(65536);

	assert(snap != NULL);
	struct sw_sb sb;

	sw_sb_init(&sb, snap, 65536);
	sw_json_snapshot(e, &sb, "127.0.0.1:57018", "disabled", "disabled", "disabled", 0);
	assert(strstr(sb.buf, "\"status\":{") != NULL);
	assert(strstr(sb.buf, "\"gnss\":{") != NULL);
	assert(strstr(sb.buf, "\"alerts\":[") != NULL);
	assert(strstr(sb.buf, "\"sightings\":[") != NULL);
	assert(strstr(sb.buf, "\"source\":\"droneid\"") != NULL);
	assert(strstr(sb.buf, "\"source\":\"elrs\"") != NULL);
	assert(strstr(sb.buf, "\"source\":\"radar\"") != NULL);
	assert(strstr(sb.buf, "\"truncated\":false}") != NULL);

	/* Tight buffer test: snapshot must roll back partial elements and stay cleanly closed */
	char tiny[1800];
	struct sw_sb tsb;

	sw_sb_init(&tsb, tiny, sizeof(tiny));
	sw_json_snapshot(e, &tsb, "127.0.0.1:57018", "disabled", "disabled", "disabled", 0);
	assert(tsb.truncated == 1);
	assert(tsb.len > 10 && tsb.buf[tsb.len - 1] == '}');
	assert(strstr(tsb.buf, "\"truncated\":true}") != NULL);
	free(snap);

	atomic_store(&stopping, 1);
	sw_bus_stop(&bt);
	assert(lstat(sock_path, &st) != 0);	/* cleanly unlinked on exit */

	sw_engine_destroy(e);
	free(e);
}

int main(void)
{
	test_gnss_parse();
	test_gnss_jam_agc_and_hysteresis();
	test_gnss_jam_cn0_and_scan();
	test_gnss_spoof_kinematic_and_uniform();
	test_bus_validation_and_live_socket();
	printf("sigwatch_fusion_check: ALL TESTS PASSED\n");
	return 0;
}
