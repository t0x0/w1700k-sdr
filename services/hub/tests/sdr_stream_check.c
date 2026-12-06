// SPDX-License-Identifier: MIT
#define SDR_STREAM_NO_MAIN
#include "../src/sdr_stream.c"

#include <assert.h>

static void write_txt(const char *path, const char *text)
{
	FILE *f = fopen(path, "wb");

	assert(f != NULL);
	assert(fputs(text, f) != EOF);
	assert(fclose(f) == 0);
}

static void read_all(const char *path, char *buf, size_t cap)
{
	FILE *f = fopen(path, "rb");

	assert(f != NULL);
	size_t n = fread(buf, 1, cap - 1, f);

	assert(fclose(f) == 0);
	buf[n] = '\0';
}

static void mk_net(const char *netdir, const char *iface, const char *mtu,
		   const char *state, const char *carrier, const char *speed)
{
	char d[320], p[384];

	snprintf(d, sizeof(d), "%s/%s", netdir, iface);
	assert(mkdir(d, 0755) == 0);
	if (mtu) { snprintf(p, sizeof(p), "%s/mtu", d); write_txt(p, mtu); }
	if (state) { snprintf(p, sizeof(p), "%s/operstate", d); write_txt(p, state); }
	if (carrier) { snprintf(p, sizeof(p), "%s/carrier", d); write_txt(p, carrier); }
	if (speed) { snprintf(p, sizeof(p), "%s/speed", d); write_txt(p, speed); }
}

static void rm_net(const char *netdir, const char *iface)
{
	static const char *const files[] = { "mtu", "operstate", "carrier", "speed" };
	char d[320], p[384];

	snprintf(d, sizeof(d), "%s/%s", netdir, iface);
	for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
		snprintf(p, sizeof(p), "%s/%s", d, files[i]);
		unlink(p);
	}
	rmdir(d);
}

int main(void)
{
	char tmpl[] = "/tmp/w1700k-sdrd-test-XXXXXX";
	char *root = mkdtemp(tmpl);

	assert(root != NULL);

	char netdir[256], status_p[320], state_p[320];

	snprintf(netdir, sizeof(netdir), "%s/net", root);
	snprintf(status_p, sizeof(status_p), "%s/status.json", root);
	snprintf(state_p, sizeof(state_p), "%s/state.json", root);
	assert(mkdir(netdir, 0755) == 0);

	mk_net(netdir, "eth2500", "9216\n", "up\n", "1\n", "2500\n");
	mk_net(netdir, "eth10g", "9216\n", "up\n", "1\n", "10000\n");
	mk_net(netdir, "ethdown", "9216\n", "down\n", "0\n", "-1\n");
	mk_net(netdir, "ethunk", "9216\n", "up\n", "1\n", "-1\n");
	mk_net(netdir, "eth1500", "1500\n", "up\n", "1\n", "2500\n");

	struct sdr_opts o = {
		.device = "/dev/w1700k-sdr",
		.stream_bin = "/usr/sbin/mt7996-stream",
		.net_dir = netdir,
		.iface = "eth2500",
		.src_ip = "10.77.0.1",
		.dst_ip = "10.77.0.10",
		.packing = "auto",
		.status_path = status_p,
		.state_path = state_p,
		.port = 7700,
		.ports = 8,
		.band = 1,
		.lo_hz = 5250000000ull,
		.rate_msps = 160,
		.filter_mhz = 160,
		.agc = 1,
	};

	int link_mbps = 0, mtu = 0, eff_piece = 0;
	char err[256] = "";

	/* 1) 2.5G + 160 Msps + auto -> "14", packing_req="auto", packing_manual=null */
	assert(resolve_link(&o, &link_mbps, &mtu, err, sizeof(err)) == 0);
	assert(link_mbps == 2500 && mtu == 9216);
	const char *p = select_packing_and_piece(&o, link_mbps, mtu, &eff_piece, err, sizeof(err));

	assert(p != NULL && strcmp(p, "14") == 0 && eff_piece == 0);

	write_status(&o, "streaming", p, "send", link_mbps, mtu, eff_piece, "");
	char buf[2048];

	read_all(status_p, buf, sizeof(buf));
	assert(strstr(buf, "\"packing\":\"14\"") != NULL);
	assert(strstr(buf, "\"packing_req\":\"auto\"") != NULL);
	assert(strstr(buf, "\"link_mbps\":2500") != NULL);

	int locked[3] = { 1, 1, 1 };

	publish_state(&o, p, link_mbps, locked);
	read_all(state_p, buf, sizeof(buf));
	assert(strstr(buf, "\"packing\": \"14\"") != NULL);
	assert(strstr(buf, "\"packing_manual\": null") != NULL);
	assert(strstr(buf, "\"link_mbps\": 2500") != NULL);

	/* 2) Explicit packing="14" -> packing_manual="14", packing_req="14" */
	o.packing = "14";
	publish_state(&o, "14", link_mbps, locked);
	read_all(state_p, buf, sizeof(buf));
	assert(strstr(buf, "\"packing_manual\": \"14\"") != NULL);
	write_status(&o, "streaming", "14", "send", link_mbps, mtu, 0, "");
	read_all(status_p, buf, sizeof(buf));
	assert(strstr(buf, "\"packing_req\":\"14\"") != NULL);

	/* 3) 10G + link_mbps_cap=2500 -> clamped to 2500 -> "14" */
	o.iface = "eth10g";
	o.packing = "auto";
	o.link_mbps_cap = 2500;
	assert(resolve_link(&o, &link_mbps, &mtu, err, sizeof(err)) == 0);
	assert(link_mbps == 2500);
	p = select_packing_and_piece(&o, link_mbps, mtu, &eff_piece, err, sizeof(err));
	assert(p != NULL && strcmp(p, "14") == 0);

	/* 4) Down link refused (never silently 10000) */
	o.iface = "ethdown";
	o.link_mbps_cap = 0;
	assert(resolve_link(&o, &link_mbps, &mtu, err, sizeof(err)) != 0);
	assert(strstr(err, "link is down") != NULL);

	/* 5) Unknown speed without cap refused for auto, allowed with --link-mbps */
	o.iface = "ethunk";
	o.link_mbps_cap = 0;
	assert(resolve_link(&o, &link_mbps, &mtu, err, sizeof(err)) != 0);
	assert(strstr(err, "speed unknown") != NULL);
	o.link_mbps_cap = 2500;
	assert(resolve_link(&o, &link_mbps, &mtu, err, sizeof(err)) == 0);
	assert(link_mbps == 2500);

	/* 6) MTU 1500 auto-derives piece=1456 */
	o.iface = "eth1500";
	o.link_mbps_cap = 0;
	o.piece = 0;
	assert(resolve_link(&o, &link_mbps, &mtu, err, sizeof(err)) == 0);
	assert(link_mbps == 2500 && mtu == 1500);
	p = select_packing_and_piece(&o, link_mbps, mtu, &eff_piece, err, sizeof(err));
	assert(p != NULL && eff_piece == 1456 && strcmp(p, "8") == 0);

	/* Reference daemon-only static functions to keep -Wall -Wextra -Werror clean */
	(void)on_signal;
	(void)usage;
	(void)run_session;

	/* Verify parse_args accepts --net-dir and --link-mbps and rejects invalid caps */
	{
		struct sdr_opts po = { .iface = "eth1", .packing = "auto", .band = 1, .rate_msps = 160, .agc = 1 };
		char *argv_ok[] = { "w1700k-sdrd", "--net-dir", netdir, "--link-mbps", "2500", "--piece", "0", "--dry-run" };

		assert(parse_args(8, argv_ok, &po) == 0);
		assert(strcmp(po.net_dir, netdir) == 0 && po.link_mbps_cap == 2500 && po.piece == 0 && po.dry_run == 1);
		char *argv_bad[] = { "w1700k-sdrd", "--link-mbps", "5" };

		assert(parse_args(3, argv_bad, &po) != 0);
	}

	unlink(status_p);
	unlink(state_p);
	rm_net(netdir, "eth2500");
	rm_net(netdir, "eth10g");
	rm_net(netdir, "ethdown");
	rm_net(netdir, "ethunk");
	rm_net(netdir, "eth1500");
	rmdir(netdir);
	rmdir(root);
	puts("sdr_stream_check: all tests passed");
	return 0;
}
