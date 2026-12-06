// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include "config.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- Per-service whitelisted runtime override schemas ---------------------------------------- */

static const struct cfg_field_spec SNIFFER_FIELDS[] = {
	{ "SNIFFER_FRAMES", "Frames", CFG_ENUM, "mgmt|all", 0, 0, 0, "mgmt" },
	{ "SNIFFER_RATE", "Rate (Msps)", CFG_ENUM, "40|80|160", 0, 0, 0, "160" },
	{ "SNIFFER_CHANNELS", "2.4G Channels (1-14)", CFG_WIFI_CHANNELS, NULL, 0, 0, 0, "1-13" },
	{ "SNIFFER_GAIN", "Gain", CFG_GAIN, NULL, 0, 0, 0, "auto" },
	{ "SNIFFER_TRIBAND", "Tri-Band 5G/6G", CFG_BOOL, NULL, 0, 1, 0, "1" },
	{ "SNIFFER_HEADER", "PCAP Header", CFG_ENUM, "ppi|radiotap", 0, 0, 0, "ppi" },
	{ "SNIFFER_FORMAT", "Capture Format", CFG_ENUM, "pcapng|pcap", 0, 0, 0, "pcapng" },
	{ "SNIFFER_BAD_FCS", "Keep Bad FCS", CFG_BOOL, NULL, 0, 1, 0, "0" },
	{ "SNIFFER_BEACON_DEDUP_MS", "Beacon Dedup (ms)", CFG_INT, NULL, 0, 10000, 0, "250" },
	{ "SNIFFER_MAC_DWELL_MS", "5/6G Dwell (ms)", CFG_INT, NULL, 20, 2000, 0, "110" },
};

static const struct cfg_field_spec SIGWATCH_FIELDS[] = {
	{ "SIGWATCH_BLE", "Passive EFR32 BLE", CFG_BOOL, NULL, 0, 1, 0, "1" },
	{ "SIGWATCH_DFS", "Band-0 DFS/RDD", CFG_BOOL, NULL, 0, 1, 0, "1" },
	{ "SIGWATCH_DFS_DWELL", "DFS Dwell (ms)", CFG_INT, NULL, 50, 10000, 0, "500" },
};

static const struct cfg_field_spec GPSVIEW_FIELDS[] = {
	{ "GPSVIEW_MODE", "GNSS Mode", CFG_ENUM, "waas|standard|rtk_msm4|rtk_msm7|rtk_base", 0, 0, 0, "waas" },
	{ "GPSVIEW_RATE_MS", "Fix Interval (ms)", CFG_ENUM, "100|200|500|1000", 0, 0, 0, "1000" },
};

static const struct cfg_field_spec SPECTRUM_FIELDS[] = {
	{ "SPECTRUM_BANDS", "Bands", CFG_ENUM, "2g4|5g|6g|2g4,5g|2g4,6g|5g,6g|all", 0, 0, 0, "2g4" },
	{ "SPECTRUM_PERF", "Perf Level (1-7)", CFG_INT, NULL, 1, 7, 0, "1" },
	{ "SPECTRUM_RATE", "Sweep Rate (0=max, 1-60 Hz)", CFG_INT, NULL, 0, 60, 1, "" },
	{ "SPECTRUM_AVG", "FFT Avg Blocks", CFG_ENUM, "1|2|4", 0, 0, 1, "2" },
	{ "SPECTRUM_GAIN", "Gain", CFG_GAIN, NULL, 0, 0, 0, "agc" },
};

static const struct cfg_field_spec RADAR_FIELDS[] = {
	{ "RADAR_BAND", "Band", CFG_ENUM, "2g4|5g|6g", 0, 0, 0, "5g" },
	{ "RADAR_CHANNEL", "Channel", CFG_INT, NULL, 1, 233, 0, "36" },
	{ "RADAR_MODE", "Sensing Mode", CFG_ENUM, "detail|range", 0, 0, 0, "detail" },
	{ "RADAR_DUAL_RX", "Dual-RX Coherent", CFG_BOOL, NULL, 0, 1, 0, "1" },
	{ "RADAR_DOPPLER_SPAN", "Doppler Span (Hz)", CFG_INT, NULL, 5, 100, 0, "25" },
	{ "RADAR_GAIN", "Gain (auto or LNA,LPF)", CFG_GAIN_NO_AGC, NULL, 0, 0, 0, "auto" },
};

static const struct cfg_field_spec ELRS_FIELDS[] = {
	{ "ELRS_RATE", "Rate (Msps)", CFG_ENUM, "40|80|160", 0, 0, 0, "160" },
	{ "ELRS_FILTER", "RF Filter (MHz)", CFG_ENUM, "20|40|80|160|320", 0, 0, 0, "320" },
	{ "ELRS_GAIN", "Gain", CFG_GAIN, NULL, 0, 0, 0, "auto" },
	{ "ELRS_MODE", "Decode Mode", CFG_ENUM, "tlm|all", 0, 0, 0, "tlm" },
	{ "ELRS_SHED_MS", "Shed Threshold (ms)", CFG_INT, NULL, 50, 5000, 0, "400" },
};

static const struct cfg_field_spec ESB_FIELDS[] = {
	{ "ESB_RATE", "Rate (Msps)", CFG_ENUM, "40|80|160", 0, 0, 0, "160" },
	{ "ESB_BAND_MODE", "Band Mode", CFG_ENUM, "wide|ism|oob|sweep160", 0, 0, 0, "wide" },
	{ "ESB_FILTER", "RF Filter (MHz)", CFG_ENUM, "20|40|80|160|320", 0, 0, 0, "320" },
	{ "ESB_GAIN", "Gain", CFG_GAIN, NULL, 0, 0, 0, "auto" },
	{ "ESB_CHANNELS", "Channels (all or 0-125)", CFG_ESB_CHANNELS, NULL, 0, 0, 0, "all" },
	{ "ESB_RATES", "Data Rates", CFG_ENUM, "all|2m|1m|250k|2m,1m", 0, 0, 0, "all" },
	{ "ESB_DUAL_RX", "Dual-RX MRC", CFG_BOOL, NULL, 0, 1, 0, "1" },
	{ "ESB_FOLLOW", "Follow Known Addrs", CFG_BOOL, NULL, 0, 1, 0, "1" },
	{ "ESB_XN297", "XN297 Mode", CFG_BOOL, NULL, 0, 1, 0, "0" },
	{ "ESB_LEGACY", "Legacy ShockBurst", CFG_BOOL, NULL, 0, 1, 0, "0" },
	{ "ESB_CRC8", "Allow 8-bit CRC", CFG_BOOL, NULL, 0, 1, 0, "0" },
};

static const struct cfg_field_spec ESB_VIDEO_FIELDS[] = {
	{ "ESB_VIDEO_MIN_PAYLOAD", "Min Payload Bytes", CFG_INT, NULL, 1, 255, 0, "24" },
	{ "ESB_VIDEO_MIN_PACKETS", "Min Packets", CFG_INT, NULL, 1, 1000, 0, "5" },
	{ "ESB_VIDEO_MIN_CONFIDENCE", "Min Confidence (%)", CFG_INT, NULL, 0, 100, 0, "50" },
};

static const struct cfg_field_spec DRONEID_FIELDS[] = {
	{ "DRONEID_BAND", "Band (auto, 0=2.4G, 1=5.8G)", CFG_ENUM, "auto|0|1", 0, 0, 0, "auto" },
	{ "DRONEID_RATE", "Rate (Msps)", CFG_ENUM, "40|80|160", 0, 0, 0, "160" },
	{ "DRONEID_FILTER", "RF Filter (MHz)", CFG_ENUM, "20|40|80|160|320", 0, 0, 0, "320" },
	{ "DRONEID_GAIN", "Gain", CFG_GAIN, NULL, 0, 0, 0, "auto" },
	{ "DRONEID_TURBO_ITERS", "Turbo Iterations", CFG_INT, NULL, 1, 16, 0, "8" },
};

static const struct cfg_field_spec SDR_FIELDS[] = {
	{ "SDR_BAND", "Band", CFG_ENUM, "0|1|2", 0, 0, 0, "1" },
	{ "SDR_RATE", "Rate (Msps)", CFG_ENUM, "40|80|160|320", 0, 0, 0, "160" },
	{ "SDR_LO", "LO (Hz, blank=default)", CFG_LO_HZ, NULL, 0, 0, 1, "" },
	{ "SDR_PACKING", "Packing", CFG_ENUM, "auto|raw|half|full|split|16|14|8|7", 0, 0, 0, "auto" },
	{ "SDR_GAIN", "Gain", CFG_GAIN, NULL, 0, 0, 0, "auto" },
	{ "SDR_DST_IP", "Host Target IPv4", CFG_IPV4, NULL, 0, 0, 0, "10.77.0.10" },
	{ "SDR_IFACE", "Export Interface (blank=auto)", CFG_IFACE, NULL, 0, 0, 1, "" },
	{ "SDR_LINK_MBPS", "Link Cap (Mbps, 0=auto)", CFG_INT, NULL, 0, 100000, 1, "" },
	{ "SDR_PIECE", "UDP Piece (0=whole)", CFG_INT, NULL, 0, 8192, 1, "" },
};

static const struct cfg_field_spec TX_FIELDS[] = {
	{ "TX_MODE", "TX Mode", CFG_ENUM, "loopback|digital|antenna", 0, 0, 0, "loopback" },
	{ "TX_BAND", "TX Band", CFG_ENUM, "0|1|2", 0, 0, 0, "0" },
};

#define ARR_LEN(a) (sizeof(a) / sizeof((a)[0]))

static const struct cfg_svc_spec ALL_SPECS[] = {
	{ "sniffer",   "sniffer.conf",   SNIFFER_FIELDS,   ARR_LEN(SNIFFER_FIELDS) },
	{ "sigwatch",  "sigwatch.conf",  SIGWATCH_FIELDS,  ARR_LEN(SIGWATCH_FIELDS) },
	{ "gpsview",   "gpsview.conf",   GPSVIEW_FIELDS,   ARR_LEN(GPSVIEW_FIELDS) },
	{ "spectrum",  "spectrum.conf",  SPECTRUM_FIELDS,  ARR_LEN(SPECTRUM_FIELDS) },
	{ "radar",     "radar.conf",     RADAR_FIELDS,     ARR_LEN(RADAR_FIELDS) },
	{ "elrs",      "elrs.conf",      ELRS_FIELDS,      ARR_LEN(ELRS_FIELDS) },
	{ "esb",       "esb.conf",       ESB_FIELDS,       ARR_LEN(ESB_FIELDS) },
	{ "esb-video", "esb-video.conf", ESB_VIDEO_FIELDS, ARR_LEN(ESB_VIDEO_FIELDS) },
	{ "droneid",   "droneid.conf",   DRONEID_FIELDS,   ARR_LEN(DRONEID_FIELDS) },
	{ "sdr",       "sdr.conf",       SDR_FIELDS,       ARR_LEN(SDR_FIELDS) },
	{ "tx",        "tx.conf",        TX_FIELDS,        ARR_LEN(TX_FIELDS) },
};

const struct cfg_svc_spec *cfg_find_service(const char *svc_id)
{
	if (!svc_id)
		return NULL;
	for (size_t i = 0; i < ARR_LEN(ALL_SPECS); i++) {
		if (strcmp(ALL_SPECS[i].svc_id, svc_id) == 0)
			return &ALL_SPECS[i];
	}
	return NULL;
}

/* Shell-safe character gate: every override value must consist strictly of [A-Za-z0-9.,_-]. */
static int value_chars_safe(const char *val)
{
	if (!val)
		return 0;
	size_t n = 0;

	for (const unsigned char *p = (const unsigned char *)val; *p; p++) {
		if (++n > 60)
			return 0;
		if (!isalnum(*p) && *p != '.' && *p != ',' && *p != '_' && *p != '-')
			return 0;
	}
	return 1;
}

static int enum_contains(const char *opts, const char *val)
{
	if (!opts || !val || !*val)
		return 0;
	size_t vlen = strlen(val);
	const char *p = opts;

	while (*p) {
		const char *bar = strchr(p, '|');
		size_t olen = bar ? (size_t)(bar - p) : strlen(p);

		if (olen == vlen && memcmp(p, val, vlen) == 0)
			return 1;
		if (!bar)
			break;
		p = bar + 1;
	}
	return 0;
}

static int parse_i64_strict(const char *s, int64_t *out)
{
	if (!s || !*s)
		return 0;
	const char *p = s;

	if (*p == '-')
		p++;
	if (!isdigit((unsigned char)*p))
		return 0;
	while (*p) {
		if (!isdigit((unsigned char)*p))
			return 0;
		p++;
	}
	char *end = NULL;

	errno = 0;
	long long v = strtoll(s, &end, 10);

	if (end == s || *end != '\0' || errno == ERANGE)
		return 0;
	*out = (int64_t)v;
	return 1;
}

static int valid_gain_spec(const char *val, int allow_agc)
{
	if (!strcmp(val, "auto") || (allow_agc && !strcmp(val, "agc")))
		return 1;
	/* Manual LNA,LPF pair: LNA in 0..4, LPF in 0..9 */
	const char *comma = strchr(val, ',');

	if (!comma || strchr(comma + 1, ',') != NULL)
		return 0;
	char a[8], b[8];
	size_t alen = (size_t)(comma - val);
	size_t blen = strlen(comma + 1);

	if (alen == 0 || alen >= sizeof(a) || blen == 0 || blen >= sizeof(b))
		return 0;
	memcpy(a, val, alen);
	a[alen] = '\0';
	memcpy(b, comma + 1, blen + 1);
	int64_t lna = -1, lpf = -1;

	return parse_i64_strict(a, &lna) && parse_i64_strict(b, &lpf) &&
	       lna >= 0 && lna <= 4 && lpf >= 0 && lpf <= 9;
}

/* Strict channel range list matching w1700k-sniffd (1..14) / w1700k-esbd (0..125). */
static int valid_channel_ranges(const char *val, int allow_all, long lo, long hi)
{
	if (allow_all && !strcmp(val, "all"))
		return 1;
	size_t len = strlen(val);

	if (len == 0 || len > 32)
		return 0;
	const char *p = val;

	while (*p) {
		if (!isdigit((unsigned char)*p))
			return 0;
		char *end = NULL;

		errno = 0;
		long a = strtol(p, &end, 10), b = a;

		if (end == p || errno == ERANGE || a < lo || a > hi)
			return 0;
		p = end;
		if (*p == '-') {
			p++;
			if (!isdigit((unsigned char)*p))
				return 0;
			errno = 0;
			b = strtol(p, &end, 10);
			if (end == p || errno == ERANGE || b < a || b > hi)
				return 0;
			p = end;
		}
		if (*p == ',') {
			if (!p[1])
				return 0;
			p++;
		} else if (*p != '\0') {
			return 0;
		}
	}
	return 1;
}

int cfg_validate_field(const struct cfg_field_spec *f, const char *val, char *err, size_t err_cap)
{
	if (!f || !val)
		return -1;
	if (*val == '\0') {
		/* Empty string always clears an override (reverts to default) */
		return 0;
	}
	if (!value_chars_safe(val)) {
		if (err && err_cap)
			snprintf(err, err_cap, "%s contains disallowed characters", f->key);
		return -1;
	}
	switch (f->type) {
	case CFG_ENUM:
		if (!enum_contains(f->options, val)) {
			if (err && err_cap)
				snprintf(err, err_cap, "%s must be one of: %s", f->key, f->options);
			return -1;
		}
		return 0;
	case CFG_BOOL:
		if (strcmp(val, "0") != 0 && strcmp(val, "1") != 0) {
			if (err && err_cap)
				snprintf(err, err_cap, "%s must be 0 or 1", f->key);
			return -1;
		}
		return 0;
	case CFG_INT: {
		int64_t v = 0;

		if (!parse_i64_strict(val, &v) || v < f->min_val || v > f->max_val) {
			if (err && err_cap)
				snprintf(err, err_cap, "%s must be an integer in [%lld, %lld]",
					 f->key, (long long)f->min_val, (long long)f->max_val);
			return -1;
		}
		if (strcmp(f->key, "SDR_PIECE") == 0 && v != 0 && (v < 256 || v > 8192)) {
			if (err && err_cap)
				snprintf(err, err_cap, "SDR_PIECE must be 0 or 256..8192");
			return -1;
		}
		if (strcmp(f->key, "SDR_LINK_MBPS") == 0 && v != 0 && (v < 10 || v > 100000)) {
			if (err && err_cap)
				snprintf(err, err_cap, "SDR_LINK_MBPS must be 0 or 10..100000");
			return -1;
		}
		return 0;
	}
	case CFG_GAIN:
		if (!valid_gain_spec(val, 1)) {
			if (err && err_cap)
				snprintf(err, err_cap, "%s must be auto, agc, or LNA,LPF (0-4,0-9)", f->key);
			return -1;
		}
		return 0;
	case CFG_GAIN_NO_AGC:
		if (!valid_gain_spec(val, 0)) {
			if (err && err_cap)
				snprintf(err, err_cap, "%s must be auto or LNA,LPF (0-4,0-9)", f->key);
			return -1;
		}
		return 0;
	case CFG_WIFI_CHANNELS:
		if (!valid_channel_ranges(val, 0, 1, 14)) {
			if (err && err_cap)
				snprintf(err, err_cap, "%s must be Wi-Fi channel list in 1..14 (e.g. 1-13)", f->key);
			return -1;
		}
		return 0;
	case CFG_ESB_CHANNELS:
		if (!valid_channel_ranges(val, 1, 0, 125)) {
			if (err && err_cap)
				snprintf(err, err_cap, "%s must be 'all' or ESB channel list in 0..125", f->key);
			return -1;
		}
		return 0;
	case CFG_IPV4: {
		struct in_addr a;

		if (inet_pton(AF_INET, val, &a) != 1) {
			if (err && err_cap)
				snprintf(err, err_cap, "%s must be a valid IPv4 address", f->key);
			return -1;
		}
		return 0;
	}
	case CFG_LO_HZ: {
		int64_t lo = 0;

		if (!parse_i64_strict(val, &lo) ||
		    lo < 2070000000ll || lo > 8000000000ll ||
		    (lo > 2750000000ll && lo < 4640000000ll)) {
			if (err && err_cap)
				snprintf(err, err_cap, "%s out of range (2070-2750 or 4640-8000 MHz in Hz)", f->key);
			return -1;
		}
		return 0;
	}
	case CFG_IFACE: {
		size_t ilen = strlen(val);

		if (ilen < 1 || ilen > 15 || !isalnum((unsigned char)val[0]) ||
		    strcmp(val, "lo") == 0 || strstr(val, "..") != NULL) {
			if (err && err_cap)
				snprintf(err, err_cap, "%s must be a valid interface name (1..15 chars)", f->key);
			return -1;
		}
		for (size_t i = 0; i < ilen; i++) {
			unsigned char ch = (unsigned char)val[i];

			if (!isalnum(ch) && ch != '_' && ch != '-' && ch != '.') {
				if (err && err_cap)
					snprintf(err, err_cap, "%s contains invalid interface characters", f->key);
				return -1;
			}
		}
		return 0;
	}
	}
	return -1;
}

static const struct cfg_field_spec *find_field(const struct cfg_svc_spec *spec, const char *key)
{
	if (!spec || !key)
		return NULL;
	for (size_t i = 0; i < spec->nfields; i++) {
		if (strcmp(spec->fields[i].key, key) == 0)
			return &spec->fields[i];
	}
	return NULL;
}

int cfg_validate_kv(const char *svc_id, const char *key, const char *val, char *err, size_t err_cap)
{
	const struct cfg_svc_spec *spec = cfg_find_service(svc_id);

	if (!spec) {
		if (err && err_cap)
			snprintf(err, err_cap, "unknown service");
		return -1;
	}
	const struct cfg_field_spec *f = find_field(spec, key);

	if (!f) {
		if (err && err_cap)
			snprintf(err, err_cap, "unknown or disallowed config key: %s", key ? key : "");
		return -1;
	}
	return cfg_validate_field(f, val, err, err_cap);
}

/* ---- Strict JSON {"values":{"KEY":"VAL",...}} parser ----------------------------------------- */

static const char *skip_ws(const char *p)
{
	while (*p && isspace((unsigned char)*p))
		p++;
	return p;
}

static int parse_plain_json_str(const char **pp, char *out, size_t cap)
{
	const char *p = *pp;

	if (*p != '"' || cap < 1)
		return 0;
	p++;
	size_t i = 0;

	while (*p && *p != '"') {
		unsigned char ch = (unsigned char)*p;

		if (ch == '\\' || ch < 0x20 || ch == 0x7f)
			return 0;
		if (i + 1 >= cap)
			return 0;
		out[i++] = (char)ch;
		p++;
	}
	if (*p != '"')
		return 0;
	out[i] = '\0';
	*pp = p + 1;
	return 1;
}

int cfg_parse_object_json(const char *body, const char *field_name, struct cfg_kv *out, size_t max_out,
			  char *err, size_t err_cap)
{
	if (!body || !field_name || !out)
		return -1;
	const char *p = skip_ws(body);

	if (*p != '{') {
		if (err && err_cap)
			snprintf(err, err_cap, "expected JSON object");
		return -1;
	}
	p = skip_ws(p + 1);

	/* Find the target object field at top level (e.g. {"values":{...}} or {"overrides":{...}}). */
	const char *vobj = NULL;

	while (*p && *p != '}') {
		char k[48];

		if (!parse_plain_json_str(&p, k, sizeof(k))) {
			if (err && err_cap)
				snprintf(err, err_cap, "invalid JSON key");
			return -1;
		}
		p = skip_ws(p);
		if (*p != ':') {
			if (err && err_cap)
				snprintf(err, err_cap, "expected ':'");
			return -1;
		}
		p = skip_ws(p + 1);
		if (strcmp(k, field_name) == 0) {
			if (*p != '{') {
				if (err && err_cap)
					snprintf(err, err_cap, "%s must be a JSON object", field_name);
				return -1;
			}
			vobj = p;
			break;
		}
		/* Skip unknown scalar or nested value cleanly */
		if (*p == '{' || *p == '[') {
			int depth = 1, in_s = 0;

			p++;
			while (*p && depth > 0) {
				if (in_s) {
					if (*p == '\\' && p[1])
						p++;
					else if (*p == '"')
						in_s = 0;
				} else if (*p == '"') {
					in_s = 1;
				} else if (*p == '{' || *p == '[') {
					depth++;
				} else if (*p == '}' || *p == ']') {
					depth--;
				}
				p++;
			}
			if (depth != 0) {
				if (err && err_cap)
					snprintf(err, err_cap, "malformed JSON");
				return -1;
			}
		} else if (*p == '"') {
			p++;
			while (*p && *p != '"') {
				if (*p == '\\' && p[1])
					p++;
				p++;
			}
			if (*p != '"')
				return -1;
			p++;
		} else {
			while (*p && *p != ',' && *p != '}')
				p++;
		}
		p = skip_ws(p);
		if (*p == ',')
			p = skip_ws(p + 1);
	}
	if (!vobj)
		return -2;

	p = skip_ws(vobj + 1);
	size_t count = 0;

	while (*p && *p != '}') {
		if (count >= max_out) {
			if (err && err_cap)
				snprintf(err, err_cap, "too many config keys");
			return -1;
		}
		struct cfg_kv *kv = &out[count];

		if (!parse_plain_json_str(&p, kv->key, sizeof(kv->key))) {
			if (err && err_cap)
				snprintf(err, err_cap, "invalid config key");
			return -1;
		}
		p = skip_ws(p);
		if (*p != ':') {
			if (err && err_cap)
				snprintf(err, err_cap, "expected ':' after key");
			return -1;
		}
		p = skip_ws(p + 1);
		if (*p == '"') {
			if (!parse_plain_json_str(&p, kv->val, sizeof(kv->val))) {
				if (err && err_cap)
					snprintf(err, err_cap, "invalid string value for %s", kv->key);
				return -1;
			}
		} else if (!strncmp(p, "null", 4)) {
			kv->val[0] = '\0';
			p += 4;
		} else if (!strncmp(p, "true", 4)) {
			snprintf(kv->val, sizeof(kv->val), "1");
			p += 4;
		} else if (!strncmp(p, "false", 5)) {
			snprintf(kv->val, sizeof(kv->val), "0");
			p += 5;
		} else if (*p == '-' || isdigit((unsigned char)*p)) {
			size_t vi = 0;

			while (*p && (isdigit((unsigned char)*p) || *p == '-')) {
				if (vi + 1 >= sizeof(kv->val))
					return -1;
				kv->val[vi++] = *p++;
			}
			kv->val[vi] = '\0';
		} else {
			if (err && err_cap)
				snprintf(err, err_cap, "unsupported value type for %s", kv->key);
			return -1;
		}
		count++;
		p = skip_ws(p);
		if (*p == ',') {
			p = skip_ws(p + 1);
			if (*p == '}') {
				if (err && err_cap)
					snprintf(err, err_cap, "trailing comma in %s", field_name);
				return -1;
			}
		} else if (*p != '}') {
			if (err && err_cap)
				snprintf(err, err_cap, "expected ',' or '}' in %s", field_name);
			return -1;
		}
	}
	if (*p != '}') {
		if (err && err_cap)
			snprintf(err, err_cap, "unterminated %s object", field_name);
		return -1;
	}
	return (int)count;
}

int cfg_parse_values_json(const char *body, struct cfg_kv *out, size_t max_out,
			  char *err, size_t err_cap)
{
	int rc = cfg_parse_object_json(body, "values", out, max_out, err, err_cap);

	if (rc == -2) {
		if (err && err_cap)
			snprintf(err, err_cap, "expected JSON object with 'values'");
		return -1;
	}
	return rc;
}

/* ---- Reading & atomically writing whitelisted conf/override files ---------------------------- */

static void upsert_kv(struct cfg_kv *kvs, size_t *nkvs, size_t max_kvs,
		      const char *key, const char *val)
{
	for (size_t i = 0; i < *nkvs; i++) {
		if (strcmp(kvs[i].key, key) == 0) {
			snprintf(kvs[i].val, sizeof(kvs[i].val), "%.*s",
				 (int)(sizeof(kvs[i].val) - 1), val);
			return;
		}
	}
	if (*nkvs < max_kvs) {
		snprintf(kvs[*nkvs].key, sizeof(kvs[*nkvs].key), "%.*s",
			 (int)(sizeof(kvs[*nkvs].key) - 1), key);
		snprintf(kvs[*nkvs].val, sizeof(kvs[*nkvs].val), "%.*s",
			 (int)(sizeof(kvs[*nkvs].val) - 1), val);
		(*nkvs)++;
	}
}

int cfg_read_file(const struct cfg_svc_spec *spec, const char *path,
		  struct cfg_kv *out, size_t max_out)
{
	if (!spec || !path || !out || max_out == 0)
		return 0;
	FILE *f = fopen(path, "r");

	if (!f)
		return 0;
	size_t count = 0;
	char line[256];

	while (fgets(line, sizeof(line), f)) {
		char *p = line;

		while (*p == ' ' || *p == '\t')
			p++;
		if (*p == '#' || *p == '\0' || *p == '\r' || *p == '\n')
			continue;
		char *eq = strchr(p, '=');

		if (!eq || eq == p)
			continue;
		*eq = '\0';
		char *k = p;
		char *v = eq + 1;

		/* Strip trailing newline/spaces and optional matching quotes */
		size_t vlen = strcspn(v, "\r\n");

		v[vlen] = '\0';
		while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t'))
			v[--vlen] = '\0';
		if (vlen >= 2 && ((v[0] == '"' && v[vlen - 1] == '"') ||
				  (v[0] == '\'' && v[vlen - 1] == '\''))) {
			v[vlen - 1] = '\0';
			v++;
		}
		const struct cfg_field_spec *fspec = find_field(spec, k);

		if (!fspec)
			continue;
		if (cfg_validate_field(fspec, v, NULL, 0) != 0)
			continue;
		upsert_kv(out, &count, max_out, k, v);
	}
	fclose(f);
	return (int)count;
}

static int write_atomic(const char *path, const char *text)
{
	char tmp[512];

	if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
		return -1;
	FILE *f = fopen(tmp, "w");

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

int cfg_write_override_file(const struct cfg_svc_spec *spec, const char *run_dir,
			    const struct cfg_kv *kvs, size_t nkvs,
			    int *out_written, char *err, size_t err_cap)
{
	if (!spec || !run_dir)
		return -1;
	/* Validate every supplied key/value strictly before writing anything. */
	for (size_t i = 0; i < nkvs; i++) {
		const struct cfg_field_spec *f = find_field(spec, kvs[i].key);

		if (!f) {
			if (err && err_cap)
				snprintf(err, err_cap, "unknown or disallowed key '%s' for %s",
					 kvs[i].key, spec->svc_id);
			return -1;
		}
		if (cfg_validate_field(f, kvs[i].val, err, err_cap) != 0)
			return -1;
	}

	char path[512];

	if (snprintf(path, sizeof(path), "%s/override.conf", run_dir) >= (int)sizeof(path))
		return -1;

	char buf[2048];
	size_t len = 0;
	int written = 0;
	int r = snprintf(buf, sizeof(buf),
			 "# Generated by w1700k-hubd (strict whitelist, service=%s)\n", spec->svc_id);

	if (r < 0 || (size_t)r >= sizeof(buf))
		return -1;
	len = (size_t)r;

	for (size_t i = 0; i < spec->nfields; i++) {
		const char *key = spec->fields[i].key;
		const char *val = NULL;

		for (size_t j = 0; j < nkvs; j++) {
			if (strcmp(kvs[j].key, key) == 0)
				val = kvs[j].val;
		}
		if (!val || val[0] == '\0')
			continue;
		r = snprintf(buf + len, sizeof(buf) - len, "%s=%s\n", key, val);
		if (r < 0 || (size_t)r >= sizeof(buf) - len) {
			if (err && err_cap)
				snprintf(err, err_cap, "override payload too large");
			return -1;
		}
		len += (size_t)r;
		written++;
	}

	if (out_written)
		*out_written = written;
	if (written == 0) {
		unlink(path);
		return 0;
	}
	mkdir(run_dir, 0755);
	if (write_atomic(path, buf) != 0) {
		if (err && err_cap)
			snprintf(err, err_cap, "cannot write override.conf");
		return -1;
	}
	return 0;
}

int cfg_merge_and_write_override(const struct cfg_svc_spec *spec, const char *run_dir,
				 const struct cfg_kv *updates, size_t nupdates,
				 int *out_written, char *err, size_t err_cap)
{
	if (!spec || !run_dir)
		return -1;
	/* Strictly validate every requested update BEFORE reading or touching disk. */
	for (size_t i = 0; i < nupdates; i++) {
		const struct cfg_field_spec *f = find_field(spec, updates[i].key);

		if (!f) {
			if (err && err_cap)
				snprintf(err, err_cap, "unknown or disallowed key '%s' for %s",
					 updates[i].key, spec->svc_id);
			return -1;
		}
		if (cfg_validate_field(f, updates[i].val, err, err_cap) != 0)
			return -1;
	}
	if (nupdates == 0) {
		if (out_written)
			*out_written = 0;
		return 0;
	}

	char path[512];
	struct cfg_kv merged[32];
	size_t nmerged = 0;

	if (snprintf(path, sizeof(path), "%s/override.conf", run_dir) < (int)sizeof(path)) {
		int existing = cfg_read_file(spec, path, merged, 32);

		if (existing > 0)
			nmerged = (size_t)existing;
	}
	for (size_t i = 0; i < nupdates; i++)
		upsert_kv(merged, &nmerged, 32, updates[i].key, updates[i].val);

	int total_written = 0;

	if (cfg_write_override_file(spec, run_dir, merged, nmerged, &total_written, err, err_cap) != 0)
		return -1;
	if (out_written)
		*out_written = (int)nupdates;
	return 0;
}

/* ---- JSON serializer for GET /api/config/<id> ------------------------------------------------ */

struct csb {
	char *buf;
	size_t cap;
	size_t len;
	int trunc;
};

static void csb_puts(struct csb *s, const char *t)
{
	while (t && *t) {
		if (s->len + 1 >= s->cap) {
			s->trunc = 1;
			return;
		}
		s->buf[s->len++] = *t++;
	}
	if (s->cap > 0)
		s->buf[s->len] = '\0';
}

static void csb_printf(struct csb *s, const char *fmt, ...)
{
	if (s->len + 1 >= s->cap) {
		s->trunc = 1;
		return;
	}
	va_list ap;

	va_start(ap, fmt);
	int r = vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);

	va_end(ap);
	if (r < 0 || (size_t)r >= s->cap - s->len) {
		s->trunc = 1;
		s->len = s->cap - 1;
		s->buf[s->len] = '\0';
	} else {
		s->len += (size_t)r;
	}
}

static void csb_str(struct csb *s, const char *v)
{
	csb_puts(s, "\"");
	for (const unsigned char *p = (const unsigned char *)(v ? v : ""); *p; p++) {
		if (*p == '"' || *p == '\\')
			csb_printf(s, "\\%c", (char)*p);
		else if (*p < 0x20 || *p == 0x7f)
			csb_printf(s, "\\u%04x", (unsigned)*p);
		else if (s->len + 1 < s->cap) {
			s->buf[s->len++] = (char)*p;
			s->buf[s->len] = '\0';
		} else {
			s->trunc = 1;
		}
	}
	csb_puts(s, "\"");
}

static const char *lookup_kv(const struct cfg_kv *kvs, int nkvs, const char *key)
{
	for (int i = 0; i < nkvs; i++)
		if (strcmp(kvs[i].key, key) == 0)
			return kvs[i].val;
	return NULL;
}

static const char *type_name(enum cfg_val_type t)
{
	switch (t) {
	case CFG_ENUM: return "enum";
	case CFG_BOOL: return "bool";
	case CFG_INT: return "int";
	case CFG_GAIN: return "gain";
	case CFG_GAIN_NO_AGC: return "gain";
	case CFG_WIFI_CHANNELS: return "channels";
	case CFG_ESB_CHANNELS: return "channels";
	case CFG_IPV4: return "ipv4";
	case CFG_LO_HZ: return "lo_hz";
	case CFG_IFACE: return "iface";
	}
	return "text";
}

int cfg_build_json(const struct cfg_svc_spec *spec, const char *conf_dir,
		   const char *run_dir, int durable_available,
		   char *out, size_t cap)
{
	if (!spec || !out || cap < 64)
		return 0;
	struct cfg_kv base[16], ov[16];
	int nbase = 0, nov = 0;
	char path[512];

	if (conf_dir && *conf_dir &&
	    snprintf(path, sizeof(path), "%s/%s", conf_dir, spec->conf_name) < (int)sizeof(path))
		nbase = cfg_read_file(spec, path, base, ARR_LEN(base));

	int has_override = 0;

	if (run_dir && *run_dir &&
	    snprintf(path, sizeof(path), "%s/override.conf", run_dir) < (int)sizeof(path)) {
		struct stat st;

		if (stat(path, &st) == 0) {
			has_override = 1;
			nov = cfg_read_file(spec, path, ov, ARR_LEN(ov));
		}
	}

	struct csb s = { .buf = out, .cap = cap, .len = 0, .trunc = 0 };

	out[0] = '\0';
	csb_puts(&s, "{\"ok\":true,\"service\":");
	csb_str(&s, spec->svc_id);
	csb_printf(&s, ",\"has_override\":%s,\"durable_available\":%s,\"fields\":[",
		   has_override ? "true" : "false",
		   durable_available ? "true" : "false");

	for (size_t i = 0; i < spec->nfields; i++) {
		const struct cfg_field_spec *f = &spec->fields[i];
		const char *bval = lookup_kv(base, nbase, f->key);
		const char *oval = lookup_kv(ov, nov, f->key);
		const char *defv = bval ? bval : f->def_val;
		const char *curv = oval ? oval : defv;

		if (i > 0)
			csb_puts(&s, ",");
		csb_puts(&s, "{\"key\":");
		csb_str(&s, f->key);
		csb_puts(&s, ",\"label\":");
		csb_str(&s, f->label);
		csb_puts(&s, ",\"type\":");
		csb_str(&s, type_name(f->type));
		csb_puts(&s, ",\"default\":");
		csb_str(&s, defv ? defv : "");
		csb_puts(&s, ",\"value\":");
		csb_str(&s, curv ? curv : "");
		csb_printf(&s, ",\"overridden\":%s", oval ? "true" : "false");
		if (f->type == CFG_ENUM && f->options) {
			csb_puts(&s, ",\"options\":[");
			const char *p = f->options;
			int first = 1;

			while (*p) {
				const char *bar = strchr(p, '|');
				size_t olen = bar ? (size_t)(bar - p) : strlen(p);
				char tok[32];

				if (olen >= sizeof(tok))
					olen = sizeof(tok) - 1;
				memcpy(tok, p, olen);
				tok[olen] = '\0';
				if (!first)
					csb_puts(&s, ",");
				csb_str(&s, tok);
				first = 0;
				if (!bar)
					break;
				p = bar + 1;
			}
			csb_puts(&s, "]");
		} else if (f->type == CFG_INT) {
			csb_printf(&s, ",\"min\":%lld,\"max\":%lld",
				   (long long)f->min_val, (long long)f->max_val);
		}
		csb_puts(&s, "}");
	}
	csb_puts(&s, "]}\n");
	return s.trunc ? 0 : (int)s.len;
}
