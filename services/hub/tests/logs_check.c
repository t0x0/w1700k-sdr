// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include "../src/logs.h"

#include <assert.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int rm_cb(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf)
{
	(void)sb;
	(void)typeflag;
	(void)ftwbuf;
	return remove(fpath);
}

static void write_bytes(const char *path, const void *data, size_t len)
{
	FILE *f = fopen(path, "wb");

	assert(f != NULL);
	if (len > 0)
		assert(fwrite(data, 1, len, f) == len);
	assert(fclose(f) == 0);
}

static void write_str(const char *path, const char *s)
{
	write_bytes(path, s, strlen(s));
}

static void test_allowlist_and_traversal(void)
{
	static const char *const valid[] = {
		"sniffer", "sigwatch", "gpsview", "spectrum", "radar",
		"elrs", "esb", "esb-video", "droneid", "sdr", "hub",
	};
	for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
		assert(logs_valid_service_id(valid[i], 0) == 1);
		assert(logs_valid_service_id(valid[i], 1) == 1);
	}
	assert(logs_valid_service_id("tx", 0) == 0);
	assert(logs_valid_service_id("tx", 1) == 1);

	static const char *const invalid[] = {
		"", "..", "../etc/passwd", "sniffer/..", "sniffer.log",
		"%2e%2e", "sniffer;id", "unknown", "hub/extra", "SNIFFER",
	};
	assert(logs_valid_service_id(NULL, 1) == 0);
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		assert(logs_valid_service_id(invalid[i], 1) == 0);
	}

	char buf[1024];

	assert(logs_build_json("/tmp", "../etc/passwd", 1, 50, 1000, buf, sizeof(buf)) == -1);
	assert(logs_build_json("/tmp", "tx", 0, 50, 1000, buf, sizeof(buf)) == -1);
	assert(logs_build_json("/tmp", "sniffer", 0, 50, 1000, buf, 300) == -1);
}

static void test_crash_loop_window(const char *dir)
{
	struct svc_restart_info ri;
	char p[512];

	/* Absent file -> clean zeros */
	logs_read_restarts(dir, "sniffer", 2000, &ri);
	assert(ri.restarts == 0 && ri.crash_loop == 0 && ri.recent_restarts == 0 && !ri.have_last_exit);

	/* 2 restarts in 60s -> not crash-looping */
	snprintf(p, sizeof(p), "%s/sniffer.restarts", dir);
	write_str(p, "count=2\nlast_exit=1995\nlast_code=1\ntimestamps=1980,1995\n");
	logs_read_restarts(dir, "sniffer", 2000, &ri);
	assert(ri.restarts == 2 && ri.recent_restarts == 2 && ri.crash_loop == 0);
	assert(ri.have_last_exit && ri.last_exit == 1995);
	assert(ri.have_last_code && ri.last_code == 1);

	/* 3 restarts within 60s -> crash_loop = 1 */
	write_str(p, "count=5\nlast_exit=1999\nlast_code=139\ntimestamps=1900,1950,1975,1999\n");
	logs_read_restarts(dir, "sniffer", 2000, &ri);
	assert(ri.restarts == 5 && ri.recent_restarts == 3 && ri.crash_loop == 1);
	assert(ri.last_code == 139);

	/* Once 61s elapse past oldest of the 3 (now=2011 -> 1950 is 61s old), crash_loop clears */
	logs_read_restarts(dir, "sniffer", 2011, &ri);
	assert(ri.restarts == 5 && ri.recent_restarts == 2 && ri.crash_loop == 0);

	/* Corrupt file tolerated cleanly */
	write_str(p, "count=bad\nlast_exit=nope\ntimestamps=abc,-5,9999999999999999999999\n");
	logs_read_restarts(dir, "sniffer", 2000, &ri);
	assert(ri.restarts == 0 && ri.crash_loop == 0 && !ri.have_last_exit);

	/* Symlink .restarts refused via O_NOFOLLOW */
	char target[512];

	snprintf(target, sizeof(target), "%s/secret.txt", dir);
	write_str(target, "count=9\ntimestamps=1990,1995,1999\n");
	snprintf(p, sizeof(p), "%s/radar.restarts", dir);
	assert(symlink(target, p) == 0);
	logs_read_restarts(dir, "radar", 2000, &ri);
	assert(ri.restarts == 0 && ri.crash_loop == 0);
}

static void test_tail_rotation_redaction_and_bounds(const char *dir)
{
	char p1[512], p2[512], pr[512];
	char *out = malloc(131072);

	assert(out != NULL);

	/* Empty / missing log returns valid empty JSON */
	int n = logs_build_json(dir, "gpsview", 0, 200, 2000, out, 131072);

	assert(n > 0);
	assert(strstr(out, "\"ok\":true,\"service\":\"gpsview\"") != NULL);
	assert(strstr(out, "\"line_count\":0,\"truncated\":false,\"log_bytes\":0,\"lines\":[]") != NULL);

	/* Rotated .log.1 (no trailing newline) + current .log + secrets to redact */
	snprintf(p1, sizeof(p1), "%s/esb.log.1", dir);
	snprintf(p2, sizeof(p2), "%s/esb.log", dir);
	snprintf(pr, sizeof(pr), "%s/esb.restarts", dir);
	write_str(p1,
		  "line-01 ok\n"
		  "line-02 sn=W1700K1234ABCD mac=aa:bb:cc:dd:ee:ff\n"
		  "line-03 no-trailing-nl");
	write_str(p2,
		  "line-04 peer=192.168.42.99 wifi_ssid=\"HomeNet\" wpa_psk=SuperSecret99\n"
		  "line-05 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKey user@host\n"
		  "line-06 w1700k-esbd: running clean\n");
	write_str(pr, "count=3\nlast_exit=1998\nlast_code=137\ntimestamps=1970,1985,1998\n");

	n = logs_build_json(dir, "esb", 0, 200, 2000, out, 131072);
	assert(n > 0);
	assert(strstr(out, "\"restarts\":3,\"recent_restarts\":3,\"crash_loop\":true") != NULL);
	assert(strstr(out, "\"last_exit\":1998,\"last_code\":137") != NULL);
	assert(strstr(out, "\"line_count\":6,\"truncated\":false") != NULL);
	assert(strstr(out, "\"line-01 ok\",\"line-02 sn=W1700K<REDACTED> mac=XX:XX:XX:XX:XX:XX\",\"line-03 no-trailing-nl\"") != NULL);
	assert(strstr(out, "line-06 w1700k-esbd: running clean") != NULL);
	assert(strstr(out, "1234ABCD") == NULL);
	assert(strstr(out, "aa:bb:cc:dd:ee:ff") == NULL);
	assert(strstr(out, "192.168.42.99") == NULL);
	assert(strstr(out, "HomeNet") == NULL);
	assert(strstr(out, "SuperSecret99") == NULL);
	assert(strstr(out, "AAAAC3NzaC1") == NULL);

	/* tail=3 returns only the newest 3 lines and marks truncated=true */
	n = logs_build_json(dir, "esb", 0, 3, 2000, out, 131072);
	assert(n > 0);
	assert(strstr(out, "\"tail\":3,\"line_count\":3,\"truncated\":true") != NULL);
	assert(strstr(out, "line-01") == NULL);
	assert(strstr(out, "line-03") == NULL);
	assert(strstr(out, "line-04") != NULL);
	assert(strstr(out, "line-06") != NULL);

	/* Symlink log file refused via O_NOFOLLOW */
	char target[512];

	snprintf(target, sizeof(target), "%s/outside.log", dir);
	write_str(target, "SHOULD_NOT_BE_READ\n");
	snprintf(p2, sizeof(p2), "%s/elrs.log", dir);
	assert(symlink(target, p2) == 0);
	n = logs_build_json(dir, "elrs", 0, 50, 2000, out, 131072);
	assert(n > 0);
	assert(strstr(out, "SHOULD_NOT_BE_READ") == NULL);
	assert(strstr(out, "\"line_count\":0") != NULL);

	/* Oversized log file (> 64 KiB) is strictly bounded and returns newest lines */
	snprintf(p2, sizeof(p2), "%s/hub.log", dir);
	FILE *f = fopen(p2, "wb");

	assert(f != NULL);
	for (int i = 0; i < 2000; i++)
		fprintf(f, "hub-entry-%04d padding-0123456789abcdef0123456789abcdef\n", i);
	assert(fclose(f) == 0);

	n = logs_build_json(dir, "hub", 0, 5, 2000, out, 131072);
	assert(n > 0);
	assert(strstr(out, "\"line_count\":5,\"truncated\":true") != NULL);
	assert(strstr(out, "hub-entry-1999") != NULL);
	assert(strstr(out, "hub-entry-1995") != NULL);
	assert(strstr(out, "hub-entry-0000") == NULL);

	/* Embedded NUL byte replaced cleanly */
	snprintf(p2, sizeof(p2), "%s/sdr.log", dir);
	const char nul_data[] = "before\0after\n";

	write_bytes(p2, nul_data, sizeof(nul_data) - 1);
	n = logs_build_json(dir, "sdr", 0, 10, 2000, out, 131072);
	assert(n > 0);
	assert(strstr(out, "\"before after\"") != NULL);

	/* Tight cap + heavy JSON escaping expansion MUST keep newest lines & drop oldest */
	snprintf(p2, sizeof(p2), "%s/droneid.log", dir);
	f = fopen(p2, "wb");
	assert(f != NULL);
	for (int i = 0; i < 20; i++)
		fprintf(f, "esc-%02d \"\"\"\\\\\\\\\"\"\" tail-check\n", i);
	assert(fclose(f) == 0);

	char tight[640];

	n = logs_build_json(dir, "droneid", 0, 200, 2000, tight, sizeof(tight));
	assert(n > 0 && (size_t)n < sizeof(tight));
	assert(strstr(tight, "\"truncated\":true") != NULL);
	assert(strstr(tight, "esc-19") != NULL);
	assert(strstr(tight, "esc-18") != NULL);
	assert(strstr(tight, "esc-00") == NULL);
	assert(strstr(tight, "esc-01") == NULL);

	free(out);
}

int main(void)
{
	char dir[] = "/tmp/w1700k-logs-check-XXXXXX";

	assert(mkdtemp(dir) != NULL);

	test_allowlist_and_traversal();
	test_crash_loop_window(dir);
	test_tail_rotation_redaction_and_bounds(dir);

	assert(nftw(dir, rm_cb, 32, FTW_DEPTH | FTW_PHYS) == 0);
	puts("logs_check: ALL TESTS PASSED");
	return 0;
}
