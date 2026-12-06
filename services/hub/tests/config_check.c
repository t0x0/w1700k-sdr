// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include "../src/config.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void test_whitelist_validation(void)
{
	char err[128];

	/* Valid values across all types */
	assert(cfg_validate_kv("sniffer", "SNIFFER_FRAMES", "all", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_TRIBAND", "0", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_GAIN", "3,9", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_GAIN", "auto", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_CHANNELS", "1,6,11", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_CHANNELS", "1-13", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_CHANNELS", "1-11,14", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_BEACON_DEDUP_MS", "10000", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_MAC_DWELL_MS", "150", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("gpsview", "GPSVIEW_MODE", "rtk_msm7", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("gpsview", "GPSVIEW_MODE", "standard", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("gpsview", "GPSVIEW_RATE_MS", "200", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("spectrum", "SPECTRUM_BANDS", "all", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("spectrum", "SPECTRUM_PERF", "7", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("spectrum", "SPECTRUM_RATE", "", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("spectrum", "SPECTRUM_RATE", "0", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("spectrum", "SPECTRUM_RATE", "60", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("spectrum", "SPECTRUM_AVG", "4", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("radar", "RADAR_GAIN", "auto", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("radar", "RADAR_GAIN", "3,9", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("elrs", "ELRS_MODE", "tlm", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("elrs", "ELRS_MODE", "all", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("droneid", "DRONEID_BAND", "auto", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("droneid", "DRONEID_BAND", "0", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("droneid", "DRONEID_BAND", "1", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sdr", "SDR_DST_IP", "10.77.0.20", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sdr", "SDR_LO", "5250000000", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sdr", "SDR_IFACE", "eth2", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sdr", "SDR_IFACE", "lan3", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sdr", "SDR_IFACE", "", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sdr", "SDR_LINK_MBPS", "2500", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sdr", "SDR_LINK_MBPS", "0", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sdr", "SDR_LINK_MBPS", "100000", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sdr", "SDR_LINK_MBPS", "", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sdr", "SDR_PIECE", "1456", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("sdr", "SDR_PIECE", "0", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("esb", "ESB_BAND_MODE", "wide", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("esb", "ESB_BAND_MODE", "ism", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("esb", "ESB_BAND_MODE", "oob", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("esb", "ESB_BAND_MODE", "sweep160", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("esb", "ESB_FILTER", "320", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("esb", "ESB_FILTER", "20", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("esb", "ESB_CHANNELS", "all", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("esb", "ESB_CHANNELS", "0-125", err, sizeof(err)) == 0);
	assert(cfg_validate_kv("tx", "TX_MODE", "loopback", err, sizeof(err)) == 0);

	/* Reject daemon-incompatible values (prevent crash loops) */
	assert(cfg_validate_kv("gpsview", "GPSVIEW_MODE", "rtk", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("gpsview", "GPSVIEW_MODE", "survey", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("gpsview", "GPSVIEW_RATE_MS", "250", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("droneid", "DRONEID_BAND", "2g4", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("droneid", "DRONEID_BAND", "5g", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("elrs", "ELRS_MODE", "rc", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("spectrum", "SPECTRUM_AVG", "3", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("spectrum", "SPECTRUM_AVG", "8", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("spectrum", "SPECTRUM_RATE", "61", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("radar", "RADAR_GAIN", "agc", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_BEACON_DEDUP_MS", "10001", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_CHANNELS", "all", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_CHANNELS", "0", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_CHANNELS", "15", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_CHANNELS", "13-1", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_CHANNELS", "1-2-3", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("esb", "ESB_BAND_MODE", "narrow", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("esb", "ESB_BAND_MODE", "wide;id", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("esb", "ESB_CHANNELS", "126", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("esb", "ESB_CHANNELS", "10-5", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("esb", "ESB_CHANNELS", "1-2-3", err, sizeof(err)) != 0);

	/* Reject disallowed keys (never allow *_EXTRA, *_PORT, *_LISTEN, or cross-service keys) */
	assert(cfg_validate_kv("sniffer", "SNIFFER_EXTRA", "--bad", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_PORT", "1234", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_LISTEN", "0.0.0.0", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SPECTRUM_BANDS", "all", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("unknown", "SNIFFER_FRAMES", "all", err, sizeof(err)) != 0);

	/* Reject shell / newline / quote / command injection attempts */
	assert(cfg_validate_kv("sniffer", "SNIFFER_FRAMES", "all; id", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_FRAMES", "all\nEVIL=1", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_GAIN", "$(id)", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_GAIN", "`id`", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_GAIN", "5,9", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_GAIN", "4,10", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_CHANNELS", "1--13", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_CHANNELS", "1;id", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sniffer", "SNIFFER_TRIBAND", "2", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("spectrum", "SPECTRUM_PERF", "8", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_DST_IP", "999.1.2.3", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_LO", "3500000000", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_IFACE", "..", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_IFACE", ".", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_IFACE", "lo", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_IFACE", "a..b", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_IFACE", "../etc", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_IFACE", "-eth1", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_IFACE", "eth1;id", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_IFACE", "interfacenametoolong", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_LINK_MBPS", "5", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_LINK_MBPS", "-1", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_LINK_MBPS", "100001", err, sizeof(err)) != 0);
	assert(cfg_validate_kv("sdr", "SDR_PIECE", "100", err, sizeof(err)) != 0);
}

static void test_json_parser(void)
{
	struct cfg_kv kvs[16];
	char err[128];

	int n = cfg_parse_values_json(
		"{\"values\":{\"SNIFFER_FRAMES\":\"all\",\"SNIFFER_TRIBAND\":false,\"SNIFFER_MAC_DWELL_MS\":120,\"SNIFFER_GAIN\":null}}",
		kvs, 16, err, sizeof(err));
	assert(n == 4);
	assert(strcmp(kvs[0].key, "SNIFFER_FRAMES") == 0 && strcmp(kvs[0].val, "all") == 0);
	assert(strcmp(kvs[1].key, "SNIFFER_TRIBAND") == 0 && strcmp(kvs[1].val, "0") == 0);
	assert(strcmp(kvs[2].key, "SNIFFER_MAC_DWELL_MS") == 0 && strcmp(kvs[2].val, "120") == 0);
	assert(strcmp(kvs[3].key, "SNIFFER_GAIN") == 0 && strcmp(kvs[3].val, "") == 0);

	/* Empty values clears overrides */
	assert(cfg_parse_values_json("{\"values\":{}}", kvs, 16, err, sizeof(err)) == 0);

	/* Reject malformed, missing values, escapes/newlines, trailing commas */
	assert(cfg_parse_values_json("{}", kvs, 16, err, sizeof(err)) < 0);
	assert(cfg_parse_values_json("{\"values\":{\"SNIFFER_FRAMES\":\"all\\nEVIL=1\"}}", kvs, 16, err, sizeof(err)) < 0);
	assert(cfg_parse_values_json("{\"values\":{\"SNIFFER_FRAMES\":\"all\",}}", kvs, 16, err, sizeof(err)) < 0);
	assert(cfg_parse_values_json("{\"values\":[]}", kvs, 16, err, sizeof(err)) < 0);
}

static void test_file_roundtrip_and_json(void)
{
	char tmpl[] = "/tmp/w1700k-cfg-test-XXXXXX";
	char *dir = mkdtemp(tmpl);

	assert(dir != NULL);

	char confd[256], rund[256], conff[320], ovf[320];

	snprintf(confd, sizeof(confd), "%s/conf", dir);
	snprintf(rund, sizeof(rund), "%s/run", dir);
	snprintf(conff, sizeof(conff), "%s/sniffer.conf", confd);
	snprintf(ovf, sizeof(ovf), "%s/override.conf", rund);
	assert(mkdir(confd, 0755) == 0);
	assert(mkdir(rund, 0755) == 0);

	FILE *f = fopen(conff, "w");

	assert(f != NULL);
	fputs("SNIFFER_FRAMES=mgmt\nSNIFFER_TRIBAND=1\nSNIFFER_EXTRA='--ignored'\n", f);
	assert(fclose(f) == 0);

	const struct cfg_svc_spec *spec = cfg_find_service("sniffer");

	assert(spec != NULL);
	struct cfg_kv kvs[2] = {
		{ "SNIFFER_FRAMES", "all" },
		{ "SNIFFER_MAC_DWELL_MS", "200" },
	};
	int written = 0;
	char err[128] = "";

	assert(cfg_write_override_file(spec, rund, kvs, 2, &written, err, sizeof(err)) == 0);
	assert(written == 2);
	assert(access(ovf, R_OK) == 0);

	char jbuf[8192];
	int jlen = cfg_build_json(spec, confd, rund, 1, jbuf, sizeof(jbuf));

	assert(jlen > 0);
	assert(strstr(jbuf, "\"has_override\":true") != NULL);
	assert(strstr(jbuf, "\"durable_available\":true") != NULL);
	assert(strstr(jbuf, "\"key\":\"SNIFFER_FRAMES\"") != NULL);
	assert(strstr(jbuf, "\"value\":\"all\",\"overridden\":true") != NULL);

	/* Rejecting an invalid key must NOT clobber existing override.conf */
	struct cfg_kv bad[1] = { { "SNIFFER_EXTRA", "evil" } };

	assert(cfg_write_override_file(spec, rund, bad, 1, &written, err, sizeof(err)) != 0);
	assert(access(ovf, R_OK) == 0);

	/* Empty kvs unlinks override.conf */
	assert(cfg_write_override_file(spec, rund, NULL, 0, &written, err, sizeof(err)) == 0);
	assert(written == 0);
	assert(access(ovf, F_OK) != 0);

	unlink(conff);
	rmdir(confd);
	rmdir(rund);
	rmdir(dir);
}

int main(void)
{
	test_whitelist_validation();
	test_json_parser();
	test_file_roundtrip_and_json();
	puts("config_check: all tests passed");
	return 0;
}
