// SPDX-License-Identifier: MIT
#ifndef W1700K_HUB_CONFIG_H
#define W1700K_HUB_CONFIG_H

#include <stddef.h>
#include <stdint.h>

enum cfg_val_type {
	CFG_ENUM = 0,
	CFG_BOOL,
	CFG_INT,
	CFG_GAIN,
	CFG_GAIN_NO_AGC,
	CFG_WIFI_CHANNELS,
	CFG_ESB_CHANNELS,
	CFG_IPV4,
	CFG_LO_HZ,
	CFG_IFACE,
};

struct cfg_field_spec {
	const char *key;
	const char *label;
	enum cfg_val_type type;
	const char *options;	/* pipe-separated enum options, or NULL */
	int64_t min_val;
	int64_t max_val;
	int allow_empty;
	const char *def_val;
};

struct cfg_svc_spec {
	const char *svc_id;
	const char *conf_name;	/* e.g. "sniffer.conf" */
	const struct cfg_field_spec *fields;
	size_t nfields;
};

struct cfg_kv {
	char key[48];
	char val[64];
};

const struct cfg_svc_spec *cfg_find_service(const char *svc_id);
int cfg_validate_field(const struct cfg_field_spec *f, const char *val, char *err, size_t err_cap);
int cfg_validate_kv(const char *svc_id, const char *key, const char *val, char *err, size_t err_cap);

/* Parse a top-level JSON object field (e.g. "values" or "overrides") containing string/int/bool/null
 * entries (strict, no escapes or control chars). Returns count >= 0, -2 if field absent, or -1 on error. */
int cfg_parse_object_json(const char *body, const char *field_name, struct cfg_kv *out, size_t max_out,
			  char *err, size_t err_cap);

/* Parse a JSON body containing {"values":{"KEY":"VAL",...}} (strict string/int/bool values,
 * no escapes or control chars). Returns count >= 0, or -1 on parse error. */
int cfg_parse_values_json(const char *body, struct cfg_kv *out, size_t max_out,
			  char *err, size_t err_cap);

/* Read whitelisted KEY=VALUE pairs from a shell conf/override file. Returns count >= 0. */
int cfg_read_file(const struct cfg_svc_spec *spec, const char *path,
		  struct cfg_kv *out, size_t max_out);

/* Validate all entries in kvs[0..nkvs-1] against spec and atomically write override.conf
 * (or unlink if zero non-empty overrides remain). Returns 0 on success, -1 on validation/IO error. */
int cfg_write_override_file(const struct cfg_svc_spec *spec, const char *run_dir,
			    const struct cfg_kv *kvs, size_t nkvs,
			    int *out_written, char *err, size_t err_cap);

/* Strictly validate updates[0..nupdates-1], merge into existing <run_dir>/override.conf, and write
 * atomically. Leaves existing file untouched on any validation error. Returns 0 on success, -1 on error. */
int cfg_merge_and_write_override(const struct cfg_svc_spec *spec, const char *run_dir,
				 const struct cfg_kv *updates, size_t nupdates,
				 int *out_written, char *err, size_t err_cap);

/* Format GET /api/config/<id> JSON payload into out[0..cap-1]. Returns length > 0 or 0 on overflow. */
int cfg_build_json(const struct cfg_svc_spec *spec, const char *conf_dir,
		   const char *run_dir, int durable_available,
		   char *out, size_t cap);

#endif
