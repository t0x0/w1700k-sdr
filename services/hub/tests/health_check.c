// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include "../src/health.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void write_text(const char *path, const char *text)
{
	FILE *f = fopen(path, "wb");

	assert(f != NULL);
	if (text) {
		size_t n = strlen(text);

		assert(fwrite(text, 1, n, f) == n);
	}
	assert(fclose(f) == 0);
}

static void test_board_parser(void)
{
	char out[32];

	assert(health_parse_board("w1700k\0extra", 12, out, sizeof(out)) == 1);
	assert(strcmp(out, "w1700k") == 0);

	assert(health_parse_board("  xr1710g \r\n", 12, out, sizeof(out)) == 1);
	assert(strcmp(out, "xr1710g") == 0);

	assert(health_parse_board("w1700k-v2.1_a\n", 14, out, sizeof(out)) == 1);
	assert(strcmp(out, "w1700k-v2.1_a") == 0);

	assert(health_parse_board("<script>alert(1)</script>", 25, out, sizeof(out)) == 0);
	assert(out[0] == '\0');

	assert(health_parse_board("w1700k;rm -rf /", 15, out, sizeof(out)) == 1);
	assert(strcmp(out, "w1700k") == 0);

	assert(health_parse_board("   \n", 4, out, sizeof(out)) == 0);
	assert(health_parse_board("", 0, out, sizeof(out)) == 0);
}

static void test_meminfo_parser(void)
{
	uint64_t mb = 0;

	const char *m1 =
		"MemTotal:        1984512 kB\n"
		"MemFree:          312000 kB\n"
		"MemAvailable:     757760 kB\n"
		"Buffers:           10240 kB\n";

	assert(health_parse_meminfo(m1, &mb) == 1);
	assert(mb == 740);

	/* Fallback when MemAvailable is absent */
	const char *m2 =
		"MemTotal:        1984512 kB\n"
		"MemFree:          204800 kB\n"
		"Buffers:           51200 kB\n"
		"Cached:           153600 kB\n";

	assert(health_parse_meminfo(m2, &mb) == 1);
	assert(mb == 400);

	assert(health_parse_meminfo("Garbage: xyz\n", &mb) == 0);
}

static void test_uptime_parser(void)
{
	uint64_t up = 0;

	assert(health_parse_uptime("3642.89 14200.12\n", &up) == 1);
	assert(up == 3642);

	assert(health_parse_uptime("0.05 0.01\n", &up) == 1);
	assert(up == 0);

	assert(health_parse_uptime("-10.5 0.0\n", &up) == 0);
	assert(health_parse_uptime("abc\n", &up) == 0);
}

static void test_ota_status_parser(void)
{
	const char *clean =
		"running=aaaa1111\n"
		"boot=installed\n"
		"loader=applies\n"
		"staged=\n"
		"previous=\n"
		"second_loader=\n"
		"loader_staged=\n"
		"loader_booted=\n";

	assert(health_parse_ota_status(clean) == 0);

	const char *pending_root =
		"running=bbbb2222\n"
		"boot=installed\n"
		"loader=applies\n"
		"staged=bbbb2222\n"
		"previous=aaaa1111\n"
		"second_loader=\n"
		"loader_staged=\n"
		"loader_booted=\n";

	assert(health_parse_ota_status(pending_root) == 1);

	const char *staged_not_rebooted =
		"running=aaaa1111\n"
		"staged=bbbb2222\n"
		"loader_staged=\n";

	assert(health_parse_ota_status(staged_not_rebooted) == 0);

	const char *pending_loader =
		"running=aaaa1111\n"
		"staged=\n"
		"second_loader=cccc3333\n"
		"loader_staged=cccc3333\n"
		"loader_booted=cccc3333\n";

	assert(health_parse_ota_status(pending_loader) == 1);

	const char *staged_loader_not_booted =
		"running=aaaa1111\n"
		"staged=\n"
		"second_loader=cccc3333\n"
		"loader_staged=cccc3333\n"
		"loader_booted=\n";

	assert(health_parse_ota_status(staged_loader_not_booted) == 0);

	const char *both_pending =
		"running=bbbb2222\n"
		"staged=bbbb2222\n"
		"second_loader=cccc3333\n"
		"loader_staged=cccc3333\n"
		"loader_booted=cccc3333\n";

	assert(health_parse_ota_status(both_pending) == 1);

	/* Read-only status-ro outputs (zero /durable access). */
	const char *ro_clean =
		"running=aaaa1111\n"
		"boot=installed\n"
		"loader=applies\n"
		"tried=\n"
		"failed=\n"
		"second_loader=\n"
		"loader_tried=\n"
		"loader_booted=\n"
		"loader_failed=\n"
		"confirmed=0\n"
		"ota_pending=0\n";

	assert(health_parse_ota_status(ro_clean) == 0);

	const char *ro_pending_root =
		"running=bbbb2222\n"
		"boot=installed\n"
		"tried=bbbb2222\n"
		"confirmed=0\n"
		"ota_pending=1\n";

	assert(health_parse_ota_status(ro_pending_root) == 1);

	const char *ro_confirmed_root =
		"running=bbbb2222\n"
		"boot=installed\n"
		"tried=bbbb2222\n"
		"confirmed=1\n"
		"ota_pending=0\n";

	assert(health_parse_ota_status(ro_confirmed_root) == 0);

	const char *ro_confirmed_overrides_pending =
		"running=bbbb2222\n"
		"tried=bbbb2222\n"
		"confirmed=1\n"
		"ota_pending=1\n";

	assert(health_parse_ota_status(ro_confirmed_overrides_pending) == 0);

	const char *ro_tried_match_no_flag =
		"running=bbbb2222\n"
		"tried=bbbb2222\n";

	assert(health_parse_ota_status(ro_tried_match_no_flag) == 1);

	const char *ro_tried_mismatch =
		"running=aaaa1111\n"
		"tried=bbbb2222\n";

	assert(health_parse_ota_status(ro_tried_mismatch) == 0);

	const char *ro_loader_pending =
		"running=aaaa1111\n"
		"tried=\n"
		"second_loader=cccc3333\n"
		"loader_tried=cccc3333\n"
		"loader_booted=cccc3333\n"
		"confirmed=0\n";

	assert(health_parse_ota_status(ro_loader_pending) == 1);

	const char *ro_loader_not_booted =
		"running=aaaa1111\n"
		"tried=\n"
		"second_loader=cccc3333\n"
		"loader_tried=cccc3333\n"
		"loader_booted=\n"
		"confirmed=0\n";

	assert(health_parse_ota_status(ro_loader_not_booted) == 0);

	assert(health_parse_ota_status("") == 0);
	assert(health_parse_ota_status(NULL) == 0);
}

static void test_thresholds(void)
{
	assert(health_temp_level(0, 99.0) == HEALTH_OK);
	assert(health_temp_level(1, 42.0) == HEALTH_OK);
	assert(health_temp_level(1, 75.0) == HEALTH_OK);
	assert(health_temp_level(1, 75.1) == HEALTH_WARN);
	assert(health_temp_level(1, 85.0) == HEALTH_WARN);
	assert(health_temp_level(1, 85.1) == HEALTH_CRIT);

	assert(health_fan_level(0, 0) == HEALTH_OK);
	assert(health_fan_level(1, 1950) == HEALTH_OK);
	assert(health_fan_level(1, 0) == HEALTH_CRIT);
}

static void test_mocked_sysfs_and_sample(void)
{
	char tmpl[] = "/tmp/w1700k-health-test-XXXXXX";
	char *root = mkdtemp(tmpl);

	assert(root != NULL);

	char p[512];
	char hwdir[256], h0[320], h1[320], netdir[256], eth1[320], eth2[320];
	char memf[256], boardf[256], upf[256];

	snprintf(hwdir, sizeof(hwdir), "%s/hwmon", root);
	snprintf(h0, sizeof(h0), "%s/hwmon0", hwdir);
	snprintf(h1, sizeof(h1), "%s/hwmon1", hwdir);
	snprintf(netdir, sizeof(netdir), "%s/net", root);
	snprintf(eth1, sizeof(eth1), "%s/eth1", netdir);
	snprintf(eth2, sizeof(eth2), "%s/eth2", netdir);
	snprintf(memf, sizeof(memf), "%s/meminfo", root);
	snprintf(boardf, sizeof(boardf), "%s/board", root);
	snprintf(upf, sizeof(upf), "%s/uptime", root);

	assert(mkdir(hwdir, 0755) == 0);
	assert(mkdir(h0, 0755) == 0);
	assert(mkdir(h1, 0755) == 0);
	assert(mkdir(netdir, 0755) == 0);
	assert(mkdir(eth1, 0755) == 0);
	assert(mkdir(eth2, 0755) == 0);

	/* hwmon0 is a decoy sensor (must be ignored) */
	snprintf(p, sizeof(p), "%s/name", h0);
	write_text(p, "coretemp\n");
	snprintf(p, sizeof(p), "%s/temp1_input", h0);
	write_text(p, "99000\n");

	/* hwmon1 is nct7802: temp1=26.5C, temp2 faulted (127C ignored), temp4=42.5C, fan1=1950 */
	snprintf(p, sizeof(p), "%s/name", h1);
	write_text(p, "nct7802\n");
	snprintf(p, sizeof(p), "%s/temp1_input", h1);
	write_text(p, "26500\n");
	snprintf(p, sizeof(p), "%s/temp1_fault", h1);
	write_text(p, "0\n");
	snprintf(p, sizeof(p), "%s/temp2_input", h1);
	write_text(p, "127000\n");
	snprintf(p, sizeof(p), "%s/temp2_fault", h1);
	write_text(p, "1\n");
	snprintf(p, sizeof(p), "%s/temp4_input", h1);
	write_text(p, "42500\n");
	snprintf(p, sizeof(p), "%s/fan1_input", h1);
	write_text(p, "1950\n");

	/* eth1 up at 5G MTU 9216; eth2 down */
	snprintf(p, sizeof(p), "%s/speed", eth1);
	write_text(p, "5000\n");
	snprintf(p, sizeof(p), "%s/mtu", eth1);
	write_text(p, "9216\n");
	snprintf(p, sizeof(p), "%s/speed", eth2);
	write_text(p, "-1\n");
	snprintf(p, sizeof(p), "%s/mtu", eth2);
	write_text(p, "1500\n");
	snprintf(p, sizeof(p), "%s/carrier", eth2);
	write_text(p, "0\n");

	write_text(memf, "MemTotal: 1984512 kB\nMemAvailable: 757760 kB\n");
	write_text(boardf, "w1700k\n");
	write_text(upf, "7215.42 25000.00\n");

	struct health_paths paths = {
		.hwmon_dir = hwdir,
		.meminfo_file = memf,
		.work_dir = root,
		.net_dir = netdir,
		.net_iface = "eth1",
		.board_file = boardf,
		.uptime_file = upf,
	};
	struct sys_health h;

	memset(&h, 0, sizeof(h));
	health_sample(&paths, &h, 12345);
	assert(h.sampled == 1);
	assert(h.last_sample_ms == 12345);
	assert(h.have_temp == 1 && fabs(h.temp_c - 42.5) < 0.01);
	assert(h.have_fan == 1 && h.fan_rpm == 1950);
	assert(h.have_mem == 1 && h.mem_avail_mb == 740);
	assert(h.have_work == 1);
	assert(h.have_eth1_mbps == 1 && h.eth1_mbps == 5000);
	assert(h.have_eth1_mtu == 1 && h.eth1_mtu == 9216);
	assert(h.have_board == 1 && strcmp(h.board, "w1700k") == 0);
	assert(h.have_uptime == 1 && h.uptime_s == 7215);

	/* Stalled fan (0 RPM) and down interface */
	snprintf(p, sizeof(p), "%s/fan1_input", h1);
	write_text(p, "0\n");
	paths.net_iface = "eth2";
	health_sample(&paths, &h, 20000);
	assert(h.have_fan == 1 && h.fan_rpm == 0);
	assert(health_fan_level(h.have_fan, h.fan_rpm) == HEALTH_CRIT);
	assert(h.have_eth1_mbps == 1 && h.eth1_mbps == 0);
	assert(h.have_eth1_mtu == 1 && h.eth1_mtu == 1500);

	/* Path traversal rejected */
	int hm = 1, m = 99, hmtu = 1, mtu = 99;

	health_sample_net(netdir, "../etc", &hm, &m, &hmtu, &mtu);
	assert(hm == 0 && hmtu == 0);

	/* Absent paths produce graceful have_* == 0 */
	struct health_paths missing = {
		.hwmon_dir = "/nonexistent/hwmon",
		.meminfo_file = "/nonexistent/meminfo",
		.work_dir = "/nonexistent/work",
		.net_dir = "/nonexistent/net",
		.net_iface = "eth1",
		.board_file = "/nonexistent/board",
		.uptime_file = "/nonexistent/uptime",
	};

	health_sample(&missing, &h, 30000);
	assert(h.have_temp == 0 && h.have_fan == 0 && h.have_mem == 0 && h.have_work == 0);
	assert(h.have_eth1_mbps == 0 && h.have_eth1_mtu == 0 && h.have_board == 0 && h.have_uptime == 0);
	assert(h.iface_count == 0);

	/* Cleanup temp files */
	snprintf(p, sizeof(p), "%s/name", h0); unlink(p);
	snprintf(p, sizeof(p), "%s/temp1_input", h0); unlink(p);
	rmdir(h0);
	snprintf(p, sizeof(p), "%s/name", h1); unlink(p);
	snprintf(p, sizeof(p), "%s/temp1_input", h1); unlink(p);
	snprintf(p, sizeof(p), "%s/temp1_fault", h1); unlink(p);
	snprintf(p, sizeof(p), "%s/temp2_input", h1); unlink(p);
	snprintf(p, sizeof(p), "%s/temp2_fault", h1); unlink(p);
	snprintf(p, sizeof(p), "%s/temp4_input", h1); unlink(p);
	snprintf(p, sizeof(p), "%s/fan1_input", h1); unlink(p);
	rmdir(h1);
	rmdir(hwdir);
	snprintf(p, sizeof(p), "%s/speed", eth1); unlink(p);
	snprintf(p, sizeof(p), "%s/mtu", eth1); unlink(p);
	rmdir(eth1);
	snprintf(p, sizeof(p), "%s/speed", eth2); unlink(p);
	snprintf(p, sizeof(p), "%s/mtu", eth2); unlink(p);
	snprintf(p, sizeof(p), "%s/carrier", eth2); unlink(p);
	rmdir(eth2);
	rmdir(netdir);
	unlink(memf);
	unlink(boardf);
	unlink(upf);
	rmdir(root);
}

static void mk_iface(const char *netdir, const char *name, const char *mtu,
		     const char *state, const char *carrier, const char *speed,
		     const char *duplex, const char *mac)
{
	char d[320], p[384];

	snprintf(d, sizeof(d), "%s/%s", netdir, name);
	assert(mkdir(d, 0755) == 0);
	if (mtu) { snprintf(p, sizeof(p), "%s/mtu", d); write_text(p, mtu); }
	if (state) { snprintf(p, sizeof(p), "%s/operstate", d); write_text(p, state); }
	if (carrier) { snprintf(p, sizeof(p), "%s/carrier", d); write_text(p, carrier); }
	if (speed) { snprintf(p, sizeof(p), "%s/speed", d); write_text(p, speed); }
	if (duplex) { snprintf(p, sizeof(p), "%s/duplex", d); write_text(p, duplex); }
	if (mac) { snprintf(p, sizeof(p), "%s/address", d); write_text(p, mac); }
}

static void rm_iface(const char *netdir, const char *name)
{
	static const char *const files[] = { "mtu", "operstate", "carrier", "speed", "duplex", "address" };
	char d[320], p[384];

	snprintf(d, sizeof(d), "%s/%s", netdir, name);
	for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
		snprintf(p, sizeof(p), "%s/%s", d, files[i]);
		unlink(p);
	}
	rmdir(d);
}

static void test_all_net_enumeration_and_order(void)
{
	char tmpl[] = "/tmp/w1700k-net-test-XXXXXX";
	char *root = mkdtemp(tmpl);

	assert(root != NULL);

	/* Populate in scrambled order to verify deterministic sorting & filtering */
	mk_iface(root, "eth0", "1500\n", "up\n", "1\n", "10000\n", "full\n", "de:ad:be:ef:00:00\n");
	mk_iface(root, "lo", "65536\n", "unknown\n", "1\n", NULL, NULL, NULL);
	mk_iface(root, "lan4", "1500\n", "down\n", "0\n", "1000\n", "full\n", "de:ad:be:ef:00:04\n");
	mk_iface(root, "usb0", "1500\n", "up\n", "1\n", "100\n", "half\n", NULL);
	mk_iface(root, "eth2", "1500\n", "down\n", "0\n", "-1\n", "unknown\n", "de:ad:be:ef:00:02\n");
	mk_iface(root, "lan3", "1500\n", "up\n", "1\n", "1000\n", "full\n", "de:ad:be:ef:00:03\n");
	mk_iface(root, "eth1", "9216\n", "up\n", "1\n", "2500\n", "full\n", "de:ad:be:ef:00:01\n");
	mk_iface(root, "nomtu", NULL, "up\n", "1\n", "1000\n", "full\n", NULL);

	struct health_paths paths = {
		.hwmon_dir = "/nonexistent",
		.meminfo_file = "/nonexistent",
		.work_dir = "/nonexistent",
		.net_dir = root,
		.net_iface = "eth1",
		.board_file = "/nonexistent",
		.uptime_file = "/nonexistent",
	};
	struct sys_health h;

	memset(&h, 0, sizeof(h));
	health_sample(&paths, &h, 42000);

	/* Backward-compatible eth1_mbps / eth1_mtu */
	assert(h.have_eth1_mbps == 1 && h.eth1_mbps == 2500);
	assert(h.have_eth1_mtu == 1 && h.eth1_mtu == 9216);

	/* Deterministic order: eth1, eth2, lan3, lan4, usb0, eth0 (lo and nomtu skipped) */
	assert(h.iface_count == 6);
	assert(strcmp(h.ifaces[0].name, "eth1") == 0);
	assert(strcmp(h.ifaces[0].state, "up") == 0 && h.ifaces[0].carrier == 1);
	assert(h.ifaces[0].speed_mbps == 2500 && strcmp(h.ifaces[0].duplex, "full") == 0);
	assert(h.ifaces[0].mtu == 9216 && h.ifaces[0].internal == 0 && h.ifaces[0].ipv4[0] == '\0');

	assert(strcmp(h.ifaces[1].name, "eth2") == 0);
	assert(strcmp(h.ifaces[1].state, "down") == 0 && h.ifaces[1].carrier == 0);
	assert(h.ifaces[1].speed_mbps == 0 && h.ifaces[1].duplex[0] == '\0' && h.ifaces[1].mtu == 1500);

	assert(strcmp(h.ifaces[2].name, "lan3") == 0);
	assert(h.ifaces[2].speed_mbps == 1000 && strcmp(h.ifaces[2].duplex, "full") == 0 && h.ifaces[2].carrier == 1);

	assert(strcmp(h.ifaces[3].name, "lan4") == 0);
	assert(h.ifaces[3].carrier == 0 && h.ifaces[3].speed_mbps == 0 && h.ifaces[3].duplex[0] == '\0');

	assert(strcmp(h.ifaces[4].name, "usb0") == 0);
	assert(h.ifaces[4].speed_mbps == 100 && strcmp(h.ifaces[4].duplex, "half") == 0 && h.ifaces[4].internal == 0);

	assert(strcmp(h.ifaces[5].name, "eth0") == 0);
	assert(h.ifaces[5].speed_mbps == 10000 && strcmp(h.ifaces[5].duplex, "full") == 0 && h.ifaces[5].internal == 1);

	rm_iface(root, "eth0");
	rm_iface(root, "lo");
	rm_iface(root, "lan4");
	rm_iface(root, "usb0");
	rm_iface(root, "eth2");
	rm_iface(root, "lan3");
	rm_iface(root, "eth1");
	rm_iface(root, "nomtu");
	rmdir(root);
}

int main(void)
{
	test_board_parser();
	test_meminfo_parser();
	test_uptime_parser();
	test_ota_status_parser();
	test_thresholds();
	test_mocked_sysfs_and_sample();
	test_all_net_enumeration_and_order();
	puts("health_check: all tests passed");
	return 0;
}
