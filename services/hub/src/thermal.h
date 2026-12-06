// SPDX-License-Identifier: MIT
/*
 * Thermal-aware PWM fan controller (nct7802) and opt-in MT7996 eco-idle auto-sleep.
 *
 * Hardware thermal safety invariants:
 *   - Default profile is FAN_PROFILE_AUTO (minimum 40% PWM, never turns fan off).
 *   - Default IDLE_RADIO_SLEEP_S is 0 (eco-idle disabled until opted in).
 *   - Sensor read failure, missing/faulted diode, NaN/Inf, or temp >= 75.0 C immediately
 *     forces fail-safe PWM 255 (100%) and sets thermal_failsafe = 1.
 *   - Clean shutdown writes PWM 255 (100%) first and restores hardware auto mode (pwm1_enable)
 *     if originally active, never leaving the fan stuck off or low.
 */
#ifndef W1700K_HUB_THERMAL_H
#define W1700K_HUB_THERMAL_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define THERMAL_ETC_CONF_DEFAULT   "/etc/w1700k/thermal.conf"
#define THERMAL_RUN_CONF_DEFAULT   "/run/w1700k-hub/thermal.conf"
#define THERMAL_RESET_BIN_DEFAULT  "/usr/sbin/mt7996-download"
#define THERMAL_RADIO_DEV_DEFAULT  "/dev/w1700k-sdr"

#define THERMAL_IDLE_SLEEP_MAX_S   3600
#define THERMAL_EMERGENCY_C        75.0
#define THERMAL_EMERGENCY_CLEAR_C  72.0
#define THERMAL_HYSTERESIS_C       2.5

#define THERMAL_PWM_MAX            255
#define THERMAL_PWM_AUTO_MIN       102   /* ~40% */
#define THERMAL_PWM_AUTO_HIGH      230   /* ~90% at 70 C */
#define THERMAL_PWM_QUIET_MIN      76    /* ~30% */
#define THERMAL_PWM_QUIET_HIGH     220   /* ~86% at 72 C */

#define THERMAL_RESET_TIMEOUT_MS   10000u
#define THERMAL_RESET_RETRY_MS     30000u

enum fan_profile {
	FAN_PROFILE_AUTO = 0,
	FAN_PROFILE_QUIET = 1,
	FAN_PROFILE_MAX = 2,
};

struct thermal_state {
	enum fan_profile profile;
	int idle_sleep_s;             /* 0 = disabled, 1..3600 = eco-idle timeout in seconds */

	int have_eff_temp;
	double eff_temp_c;            /* hysteresis-filtered effective temperature */
	int emergency_latched;        /* 1 while >= 75 C emergency override is held */
	int thermal_failsafe;         /* 1 on missing/faulted/NaN sensor or >= 75 C */

	int pwm;                      /* current target PWM 0..255 */
	int pwm_pct;                  /* 0..100 */
	int pwm_applied;              /* 1 if last target PWM was successfully written to sysfs */
	int last_written_pwm;
	int pwm_touched;              /* 1 if we ever wrote pwm1 or pwm1_enable */
	int have_orig_pwm_enable;
	int orig_pwm_enable;

	/* Eco-idle auto-sleep state */
	int radio_loaded;             /* 1 if radio was observed active or warm/state file exists */
	int radio_eco_sleep;          /* 1 after successful mt7996-download --reset while idle */
	uint64_t idle_since_ms;       /* monotonic ms when radio became idle (0 while active) */
	uint64_t next_reset_ms;       /* retry backoff after failed reset */
	int reset_active;             /* 1 while async mt7996-download --reset child is running */
	pid_t reset_pid;
	uint64_t reset_deadline_ms;
};

void thermal_init(struct thermal_state *st);
const char *thermal_profile_name(enum fan_profile p);
int thermal_parse_profile(const char *s, enum fan_profile *out);
int thermal_pwm_to_pct(int pwm);

/* Load defaults + optional etc_conf + optional run_conf (run_conf overrides etc_conf). */
void thermal_load_conf(struct thermal_state *st, const char *etc_path, const char *run_path);

/* Atomically write FAN_PROFILE & IDLE_RADIO_SLEEP_S to run_path (creating parent dir). */
int thermal_write_run_conf(const char *run_path, enum fan_profile profile, int idle_sleep_s);

/* Strict flat JSON parser for POST /api/thermal:
 * {"profile":"auto|quiet|max","idle_sleep_s":0..3600} (either or both required).
 * Returns 0 on valid input, -1 on error with reason in err. */
int thermal_parse_request_json(const char *body,
			       int *have_profile, enum fan_profile *out_profile,
			       int *have_idle, int *out_idle_s,
			       char *err, size_t err_cap);

/* Pure curve + hysteresis + failsafe calculation (updates st->eff_temp_c, st->pwm,
 * st->pwm_pct, st->thermal_failsafe; does not touch sysfs). */
int thermal_compute_pwm(struct thermal_state *st, int have_temp, double temp_c);

/* Compute PWM from current temperature sample and apply to nct7802 sysfs under hwmon_dir. */
void thermal_step_fan(struct thermal_state *st, const char *hwmon_dir, int have_temp, double temp_c);

/* Reset hysteresis (e.g., on manual profile change) and immediately re-evaluate & apply PWM. */
void thermal_set_config(struct thermal_state *st, const char *hwmon_dir,
			enum fan_profile profile, int idle_sleep_s,
			int have_temp, double temp_c);

/* Non-blocking eco-idle state machine & async `mt7996-download <dev> --reset` reaper/launcher.
 * Call periodically from the main poll() loop. */
void thermal_eco_tick(struct thermal_state *st, int radio_active, int job_active,
		      const char *state_file, const char *reset_bin, const char *radio_dev,
		      uint64_t now_ms);

/* Abort & reap any in-flight eco-idle `mt7996-download --reset` child (call before starting a radio service). */
void thermal_abort_reset(struct thermal_state *st);

/* Fail-safe shutdown: aborts any in-flight reset child, writes PWM 255 (100%) first,
 * and restores hardware auto mode (pwm1_enable) if originally active. */
void thermal_shutdown(struct thermal_state *st, const char *hwmon_dir);

#endif
