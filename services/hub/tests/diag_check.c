// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include "../src/diag.h"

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

static void mkp(const char *path)
{
	char tmp[512];

	snprintf(tmp, sizeof(tmp), "%s", path);
	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			mkdir(tmp, 0755);
			*p = '/';
		}
	}
	mkdir(tmp, 0755);
}

static void write_file(const char *path, const char *text)
{
	char dir[512];

	snprintf(dir, sizeof(dir), "%s", path);
	char *sl = strrchr(dir, '/');

	if (sl) {
		*sl = '\0';
		mkp(dir);
	}
	FILE *f = fopen(path, "wb");

	assert(f != NULL);
	if (text) {
		size_t n = strlen(text);

		assert(fwrite(text, 1, n, f) == n);
	}
	assert(fclose(f) == 0);
}

static void test_redaction(void)
{
	char out[512];

	/* Device serials redacted, short product names preserved. */
	diag_redact_text("board=w1700k daemon=w1700k-sniffd sn=W1700K1234ABCD alt=xr1710g99887766",
			 out, sizeof(out));
	assert(strstr(out, "board=w1700k") != NULL);
	assert(strstr(out, "w1700k-sniffd") != NULL);
	assert(strstr(out, "W1700K<REDACTED>") != NULL);
	assert(strstr(out, "XR1710G<REDACTED>") != NULL);
	assert(strstr(out, "1234ABCD") == NULL);
	assert(strstr(out, "99887766") == NULL);

	/* MAC addresses (colon & dash) redacted; PCI BDF preserved. */
	diag_redact_text("pci=0000:01:00.0 mac1=de:ad:be:ef:00:11 mac2=AA-BB-CC-DD-EE-FF",
			 out, sizeof(out));
	assert(strstr(out, "0000:01:00.0") != NULL);
	assert(strstr(out, "de:ad:be:ef:00:11") == NULL);
	assert(strstr(out, "AA-BB-CC-DD-EE-FF") == NULL);
	assert(strstr(out, "XX:XX:XX:XX:XX:XX") != NULL);

	/* IPv4 redacted; 3-part kernel version preserved. */
	diag_redact_text("Linux 6.6.11 aarch64 ip=192.168.42.99 peer=10.77.0.10",
			 out, sizeof(out));
	assert(strstr(out, "6.6.11") != NULL);
	assert(strstr(out, "192.168.42.99") == NULL);
	assert(strstr(out, "10.77.0.10") == NULL);
	assert(strstr(out, "<REDACTED_IP>") != NULL);

	/* Wi-Fi SSID, PSK, password, token, API key redacted (both plain and JSON). */
	diag_redact_text("wifi_ssid=\"MyHomeNet\" wpa_psk=SuperSecret99 password:hunter2 \"token\":\"tok_12345\"",
			 out, sizeof(out));
	assert(strstr(out, "MyHomeNet") == NULL);
	assert(strstr(out, "SuperSecret99") == NULL);
	assert(strstr(out, "hunter2") == NULL);
	assert(strstr(out, "tok_12345") == NULL);
	assert(strstr(out, "\"<REDACTED>\"") != NULL);

	/* SSH / PEM keys redacted. */
	diag_redact_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterial user@host\n"
			 "-----BEGIN OPENSSH PRIVATE KEY-----\nok",
			 out, sizeof(out));
	assert(strstr(out, "AAAAC3NzaC1") == NULL);
	assert(strstr(out, "PRIVATE KEY") == NULL);
	assert(strstr(out, "<REDACTED_KEY>") != NULL);
	assert(strstr(out, "\nok") != NULL);

	/* Small buffer & NULL safety. */
	assert(diag_redact_text(NULL, out, sizeof(out)) == 0);
	assert(out[0] == '\0');
	assert(diag_redact_text("W1700K12345678", out, 1) == 0);
	assert(out[0] == '\0');
	diag_redact_text("W1700K12345678", out, 8);
	assert(strlen(out) < 8);
}

static void test_synthetic_tree(void)
{
	char root[] = "/tmp/w1700k-diag-check-XXXXXX";

	assert(mkdtemp(root) != NULL);

	char p[512];

	/* /proc */
	snprintf(p, sizeof(p), "%s/proc/version", root);
	write_file(p, "Linux 6.6.11-w1700k aarch64 host=192.168.1.50\n");
	snprintf(p, sizeof(p), "%s/proc/uptime", root);
	write_file(p, "7260.42 28000.11\n");
	snprintf(p, sizeof(p), "%s/proc/loadavg", root);
	write_file(p, "0.42 0.31 0.25 1/120 555\n");
	snprintf(p, sizeof(p), "%s/proc/meminfo", root);
	write_file(p, "MemTotal:        1984512 kB\nMemFree:          409600 kB\nMemAvailable:     757760 kB\n");
	snprintf(p, sizeof(p), "%s/proc/device-tree/chosen/w1700k,board", root);
	write_file(p, "w1700k\n");
	snprintf(p, sizeof(p), "%s/proc/device-tree/model", root);
	write_file(p, "W1700K SDR Unit W1700K99887766 mac=11:22:33:44:55:66\n");

	/* Live daemon PID 4242 + zombie PID 4243 */
	snprintf(p, sizeof(p), "%s/proc/4242/comm", root);
	write_file(p, "w1700k-sniffd\n");
	snprintf(p, sizeof(p), "%s/proc/4242/stat", root);
	write_file(p, "4242 (w1700k-sniffd) S 1 4242 4242 0 -1 0\n");
	snprintf(p, sizeof(p), "%s/proc/4242/status", root);
	write_file(p, "Name:\tw1700k-sniffd\nVmRSS:\t    6144 kB\n");

	snprintf(p, sizeof(p), "%s/proc/4243/comm", root);
	write_file(p, "w1700k-esbd\n");
	snprintf(p, sizeof(p), "%s/proc/4243/stat", root);
	write_file(p, "4243 (w1700k-esbd) Z 1 4243 4243 0 -1 0\n");

	/* hwmon: nct7802 with valid temp, open diode >=125C, faulted temp, fan & pwm */
	snprintf(p, sizeof(p), "%s/sys/class/hwmon/hwmon0/name", root);
	write_file(p, "nct7802\n");
	snprintf(p, sizeof(p), "%s/sys/class/hwmon/hwmon0/temp1_input", root);
	write_file(p, "42500\n");
	snprintf(p, sizeof(p), "%s/sys/class/hwmon/hwmon0/temp2_input", root);
	write_file(p, "127000\n");
	snprintf(p, sizeof(p), "%s/sys/class/hwmon/hwmon0/temp3_fault", root);
	write_file(p, "1\n");
	snprintf(p, sizeof(p), "%s/sys/class/hwmon/hwmon0/temp3_input", root);
	write_file(p, "55000\n");
	snprintf(p, sizeof(p), "%s/sys/class/hwmon/hwmon0/fan1_input", root);
	write_file(p, "1950\n");
	snprintf(p, sizeof(p), "%s/sys/class/hwmon/hwmon0/pwm1", root);
	write_file(p, "128\n");

	/* UBI device + volume */
	snprintf(p, sizeof(p), "%s/sys/class/ubi/ubi0/mtd_num", root);
	write_file(p, "2\n");
	snprintf(p, sizeof(p), "%s/sys/class/ubi/ubi0/eraseblock_size", root);
	write_file(p, "126976\n");
	snprintf(p, sizeof(p), "%s/sys/class/ubi/ubi0/total_eraseblocks", root);
	write_file(p, "200\n");
	snprintf(p, sizeof(p), "%s/sys/class/ubi/ubi0/avail_eraseblocks", root);
	write_file(p, "40\n");
	snprintf(p, sizeof(p), "%s/sys/class/ubi/ubi0/bad_peb_count", root);
	write_file(p, "2\n");
	snprintf(p, sizeof(p), "%s/sys/class/ubi/ubi0/max_ec", root);
	write_file(p, "17\n");
	snprintf(p, sizeof(p), "%s/sys/class/ubi/ubi0/reserved_for_bad", root);
	write_file(p, "20\n");

	snprintf(p, sizeof(p), "%s/sys/class/ubi/ubi0_0/name", root);
	write_file(p, "rootfs\n");
	snprintf(p, sizeof(p), "%s/sys/class/ubi/ubi0_0/reserved_ebs", root);
	write_file(p, "60\n");
	snprintf(p, sizeof(p), "%s/sys/class/ubi/ubi0_0/usable_eb_size", root);
	write_file(p, "126976\n");
	snprintf(p, sizeof(p), "%s/sys/class/ubi/ubi0_0/data_bytes", root);
	write_file(p, "4911104\n");

	/* MTD partition + mtd0ro alias (must be skipped) */
	snprintf(p, sizeof(p), "%s/sys/class/mtd/mtd0/name", root);
	write_file(p, "system\n");
	snprintf(p, sizeof(p), "%s/sys/class/mtd/mtd0/size", root);
	write_file(p, "33554432\n");
	snprintf(p, sizeof(p), "%s/sys/class/mtd/mtd0/erasesize", root);
	write_file(p, "131072\n");
	snprintf(p, sizeof(p), "%s/sys/class/mtd/mtd0/writesize", root);
	write_file(p, "2048\n");
	snprintf(p, sizeof(p), "%s/sys/class/mtd/mtd0/oobsize", root);
	write_file(p, "64\n");
	snprintf(p, sizeof(p), "%s/sys/class/mtd/mtd0/bad_blocks", root);
	write_file(p, "1\n");
	snprintf(p, sizeof(p), "%s/sys/class/mtd/mtd0/ecc_failures", root);
	write_file(p, "0\n");
	snprintf(p, sizeof(p), "%s/sys/class/mtd/mtd0/corrected_bits", root);
	write_file(p, "3\n");
	snprintf(p, sizeof(p), "%s/sys/class/mtd/mtd0ro/name", root);
	write_file(p, "system_ro\n");

	/* Network interface with MAC file that must NEVER be read or leaked */
	snprintf(p, sizeof(p), "%s/sys/class/net/eth1/operstate", root);
	write_file(p, "up\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/eth1/carrier", root);
	write_file(p, "1\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/eth1/speed", root);
	write_file(p, "5000\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/eth1/duplex", root);
	write_file(p, "full\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/eth1/mtu", root);
	write_file(p, "9216\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/eth1/address", root);
	write_file(p, "aa:bb:cc:dd:ee:ff\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/eth1/statistics/rx_packets", root);
	write_file(p, "123456\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/eth1/statistics/tx_packets", root);
	write_file(p, "654321\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/eth1/statistics/rx_dropped", root);
	write_file(p, "7\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/eth1/statistics/tx_dropped", root);
	write_file(p, "0\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/eth1/statistics/rx_errors", root);
	write_file(p, "2\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/eth1/statistics/tx_errors", root);
	write_file(p, "0\n");
	snprintf(p, sizeof(p), "%s/sys/class/net/lo/mtu", root);
	write_file(p, "65536\n");

	/* PCIe + module + /dev/w1700k-sdr + firmware.json + state.json */
	snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:01:00.0/vendor", root);
	write_file(p, "0x14c3\n");
	snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:01:00.0/device", root);
	write_file(p, "0x7990\n");
	snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:01:00.0/current_link_speed", root);
	write_file(p, "8.0 GT/s PCIe\n");
	snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:01:00.0/current_link_width", root);
	write_file(p, "2\n");
	snprintf(p, sizeof(p), "%s/sys/bus/pci/devices/0000:01:00.0/driver", root);
	assert(symlink("/sys/bus/pci/drivers/w1700k_sdr", p) == 0);

	snprintf(p, sizeof(p), "%s/sys/module/w1700k_sdr/initstate", root);
	write_file(p, "live\n");
	snprintf(p, sizeof(p), "%s/sys/module/w1700k_sdr/refcnt", root);
	write_file(p, "1\n");

	snprintf(p, sizeof(p), "%s/dev/w1700k-sdr", root);
	write_file(p, "{\"abi\":4,\"driver\":\"w1700k_sdr\",\"pci\":\"0000:01:00.0\",\"online\":true,\"streaming\":true}\n");

	snprintf(p, sizeof(p), "%s/usr/share/w1700k/firmware/firmware.json", root);
	write_file(p, "{\"schema\":4,\"images\":[{\"role\":\"wm\",\"sha256\":\"abcdef0123456789abcdef\"}]}\n");

	char state_p[512], hw_p[512], net_p[512], bd_p[512], mem_p[512], up_p[512];

	snprintf(state_p, sizeof(state_p), "%s/tmp/w1700k-state.json", root);
	write_file(state_p, "{\"loaded\":true,\"tx\":false,\"session\":\"sniffer\",\"busy\":\"ssid=SecretNet\",\"firmware_sha256\":\"0123456789abcdef9999\"}");
	snprintf(hw_p, sizeof(hw_p), "%s/sys/class/hwmon", root);
	snprintf(net_p, sizeof(net_p), "%s/sys/class/net", root);
	snprintf(bd_p, sizeof(bd_p), "%s/proc/device-tree/chosen/w1700k,board", root);
	snprintf(mem_p, sizeof(mem_p), "%s/proc/meminfo", root);
	snprintf(up_p, sizeof(up_p), "%s/proc/uptime", root);

	struct diag_paths dp = {
		.root = root,
		.hwmon_dir = hw_p,
		.work_dir = root,
		.net_dir = net_p,
		.state_file = state_p,
		.board_file = bd_p,
		.meminfo_file = mem_p,
		.uptime_file = up_p,
	};
	struct diag_sys_in si = {
		.cpu_valid = 1,
		.cpu_pct = 18.5,
		.ota_pending = 0,
		.ota_known = 1,
		.self_pid = 9999,
	};
	struct diag_svc_in svcs[2] = {
		{ .id = "sniffer", .daemon = "w1700k-sniffd", .state = "running", .running = 1, .held = 0 },
		{ .id = "esb", .daemon = "w1700k-esbd", .state = "stopped", .running = 0, .held = 1 },
	};

	char *out = malloc(32768);

	assert(out != NULL);

	/* JSON output checks */
	int jlen = diag_build(&dp, &si, svcs, 2, 0, out, 32768);

	assert(jlen > 100);
	assert(strstr(out, "\"schema\":1,\"redacted\":true") != NULL);
	assert(strstr(out, "\"board\":\"w1700k\"") != NULL);
	assert(strstr(out, "W1700K<REDACTED>") != NULL);
	assert(strstr(out, "99887766") == NULL);
	assert(strstr(out, "11:22:33:44:55:66") == NULL);
	assert(strstr(out, "aa:bb:cc:dd:ee:ff") == NULL);
	assert(strstr(out, "192.168.1.50") == NULL);
	assert(strstr(out, "SecretNet") == NULL);
	assert(strstr(out, "\"value\":42.5,\"unit\":\"C\"") != NULL);
	assert(strstr(out, "127.0") == NULL);
	assert(strstr(out, "55.0") == NULL);
	assert(strstr(out, "\"value\":1950,\"unit\":\"RPM\"") != NULL);
	assert(strstr(out, "\"max_ec\":17") != NULL);
	assert(strstr(out, "\"bad_pebs\":2") != NULL);
	assert(strstr(out, "\"name\":\"rootfs\"") != NULL);
	assert(strstr(out, "\"bad_blocks\":1") != NULL);
	assert(strstr(out, "system_ro") == NULL);
	assert(strstr(out, "\"iface\":\"eth1\"") != NULL);
	assert(strstr(out, "\"speed_mbps\":5000") != NULL);
	assert(strstr(out, "\"mtu\":9216") != NULL);
	assert(strstr(out, "\"rx_dropped\":7") != NULL);
	assert(strstr(out, "\"iface\":\"lo\"") == NULL);
	assert(strstr(out, "\"slot\":\"0000:01:00.0\"") != NULL);
	assert(strstr(out, "\"driver\":\"w1700k_sdr\"") != NULL);
	assert(strstr(out, "\"module_state\":\"live\"") != NULL);
	assert(strstr(out, "\"online\":true") != NULL);
	assert(strstr(out, "\"pid\":4242,\"rss_kb\":6144") != NULL);
	assert(strstr(out, "\"pid\":4243") == NULL);

	/* Plain-text output checks */
	int tlen = diag_build(&dp, &si, svcs, 2, 1, out, 32768);

	assert(tlen > 100);
	assert(strstr(out, "# W1700K Sanitized Diagnostics Report") != NULL);
	assert(strstr(out, "board: w1700k") != NULL);
	assert(strstr(out, "max_ec: 17") != NULL);
	assert(strstr(out, "aa:bb:cc:dd:ee:ff") == NULL);
	assert(strstr(out, "99887766") == NULL);
	assert(strstr(out, "SecretNet") == NULL);

	/* Corrupt /dev/w1700k-sdr JSON must yield status:null rather than broken JSON. */
	snprintf(p, sizeof(p), "%s/dev/w1700k-sdr", root);
	write_file(p, "{broken_json_no_end");
	jlen = diag_build(&dp, &si, svcs, 2, 0, out, 32768);
	assert(jlen > 100);
	assert(strstr(out, "\"status\":null") != NULL);

	/* Buffer overflow returns -1 cleanly. */
	assert(diag_build(&dp, &si, svcs, 2, 0, out, 128) == -1);
	assert(diag_build(&dp, &si, svcs, 2, 1, out, 128) == -1);

	free(out);
	assert(nftw(root, rm_cb, 32, FTW_DEPTH | FTW_PHYS) == 0);
}

int main(void)
{
	test_redaction();
	test_synthetic_tree();
	puts("diag_check: ALL TESTS PASSED");
	return 0;
}
