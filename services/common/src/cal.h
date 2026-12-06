/* SPDX-License-Identifier: MIT */
/*
 * Per-band absolute dBm calibration profile loader & lookup (cal.json).
 *
 * Schema (version 1):
 *   {
 *     "version": 1,
 *     "bands": {
 *       "0": [{"freq_mhz": 2442, "lna": 4, "lpf": 9, "dbfs_to_dbm": -12.4}, ...],
 *       "1": [...],
 *       "2": [...]
 *     }
 *   }
 *
 * Search order (never mounts or touches /durable):
 *   1. Explicit path (--cal / explicit_path)
 *   2. W1700K_CAL_PATH environment variable
 *   3. /etc/w1700k/cal.json
 *   4. /run/w1700k-cal.json
 *
 * If no default profile exists, cleanly reports calibrated = 0 so services fall back
 * transparently to uncalibrated dBFS.
 */
#ifndef W1700K_CAL_H
#define W1700K_CAL_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define W1700K_CAL_VERSION         1
#define W1700K_CAL_NUM_BANDS       3
#define W1700K_CAL_MAX_FILE_BYTES  65536u
#define W1700K_CAL_MAX_POINTS      512u
#define W1700K_CAL_LNA_MIN         0
#define W1700K_CAL_LNA_MAX         4
#define W1700K_CAL_LPF_MIN         0
#define W1700K_CAL_LPF_MAX         9
#define W1700K_CAL_OFFSET_MIN_DB   (-150.0)
#define W1700K_CAL_OFFSET_MAX_DB   (50.0)
#define W1700K_CAL_FREQ_MIN_MHZ    1.0
#define W1700K_CAL_FREQ_MAX_MHZ    20000.0
#define W1700K_CAL_PATH_MAX        256u
#define W1700K_CAL_LPF_STEP_DB     2.0

#define W1700K_CAL_ENV_PATH        "W1700K_CAL_PATH"
#define W1700K_CAL_ETC_PATH        "/etc/w1700k/cal.json"
#define W1700K_CAL_RUN_PATH        "/run/w1700k-cal.json"

struct w1700k_cal_point {
	double freq_mhz;
	double dbfs_to_dbm;
	int lna;
	int lpf;
};

typedef struct w1700k_cal {
	int calibrated;
	int version;
	char path[W1700K_CAL_PATH_MAX];
	struct w1700k_cal_point *points[W1700K_CAL_NUM_BANDS];
	size_t count[W1700K_CAL_NUM_BANDS];
} w1700k_cal_t;

void w1700k_cal_init(w1700k_cal_t *cal);
void w1700k_cal_free(w1700k_cal_t *cal);

int w1700k_cal_parse(w1700k_cal_t *cal, const char *json, size_t len,
		     char *err, size_t err_cap);
int w1700k_cal_load_file(w1700k_cal_t *cal, const char *path,
			 char *err, size_t err_cap);
int w1700k_cal_load_default(w1700k_cal_t *cal, const char *explicit_path,
			    char *err, size_t err_cap);
int w1700k_cal_load_paths(w1700k_cal_t *cal, const char *explicit_path,
			  const char *env_path, const char *etc_path, const char *run_path,
			  char *err, size_t err_cap);

/* Look up dbfs_to_dbm offset (dB) so that dBm = dBFS + *out_offset_db.
 * Uses exact (lna, lpf) rung with linear frequency interpolation (edge-clamped),
 * or nearest-rung gain-step fallback when exact rung is absent in that band.
 * Returns 0 on success, -1 if uncalibrated or invalid parameters. */
int w1700k_cal_dbfs_to_dbm(const w1700k_cal_t *cal, int band, double freq_mhz,
			   int lna, int lpf, double *out_offset_db);

int w1700k_cal_lookup(const w1700k_cal_t *cal, int band, double freq_mhz,
		      int lna, int lpf, int allow_fallback,
		      double *out_offset_db, int *out_exact_rung);

/* Nominal relative front-end gain (dB above LNA=0, LPF=0) for nearest-rung fallback. */
double w1700k_cal_rung_gain_db(int lna, int lpf);

#ifdef __cplusplus
}
#endif

#endif
