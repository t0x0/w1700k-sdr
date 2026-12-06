// SPDX-License-Identifier: MIT
/*
 * ASAN + UBSAN unit test harness for services/hub/src/thermal.{h,c}.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "thermal.h"

static void write_str(const char *path, const char *s)
{
	FILE *f = fopen(path, "w");

	assert(f != NULL);
	assert(fputs(s, f) != EOF);
	assert(fclose(f) == 0);
}

static int read_int(const char *path)
{
	FILE *f = fopen(path, "r");

	assert(f != NULL);
	int v = -999;

	assert(fscanf(f, "%d", &v) == 1);
	fclose(f);
	return v;
}

static void test_curves_and_hysteresis(void)
{
	struct thermal_state st;

	/* 1. AUTO curve: <45 -> 102 (40%), 45..70 linear (102..230), >=75 -> 255 (100% failsafe) */
	thermal_init(&st);
	assert(st.profile == FAN_PROFILE_AUTO);
	assert(st.idle_sleep_s == 0);

	assert(thermal_compute_pwm(&st, 1, 35.0) == 102);
	assert(st.pwm_pct == 40);
	assert(st.thermal_failsafe == 0);

	assert(thermal_compute_pwm(&st, 1, 45.0) == 102);
	assert(thermal_compute_pwm(&st, 1, 57.5) == 166);
	assert(st.pwm_pct == 65);
	assert(thermal_compute_pwm(&st, 1, 70.0) == 230);
	assert(st.pwm_pct == 90);
	assert(st.thermal_failsafe == 0);

	/* Downward hysteresis: cooling from 70.0 -> 68.0 (delta 2.0 < 2.5) holds 230 (no hunting!) */
	assert(thermal_compute_pwm(&st, 1, 68.0) == 230);
	assert(thermal_compute_pwm(&st, 1, 69.5) == 230);
	assert(thermal_compute_pwm(&st, 1, 68.0) == 230);
	/* Cooling by >= 2.5 C (70.0 -> 67.0) steps down smoothly */
	int p67 = thermal_compute_pwm(&st, 1, 67.0);

	assert(p67 < 230 && p67 > 200);
	/* Cooling all the way to 40 C returns to 102 */
	assert(thermal_compute_pwm(&st, 1, 40.0) == 102);

	/* Emergency >= 75 C latches failsafe 255 until <= 72 C */
	assert(thermal_compute_pwm(&st, 1, 75.0) == 255);
	assert(st.pwm_pct == 100);
	assert(st.thermal_failsafe == 1);
	assert(thermal_compute_pwm(&st, 1, 73.5) == 255);
	assert(st.thermal_failsafe == 1);
	int p72 = thermal_compute_pwm(&st, 1, 72.0);

	assert(st.thermal_failsafe == 0);
	assert(p72 < 255 && p72 >= 230);

	/* 2. QUIET curve: <50 -> 76 (30%), 50..72 linear (76..220), >=75 -> 255 failsafe */
	thermal_init(&st);
	st.profile = FAN_PROFILE_QUIET;
	assert(thermal_compute_pwm(&st, 1, 42.0) == 76);
	assert(st.pwm_pct == 30);
	assert(thermal_compute_pwm(&st, 1, 50.0) == 76);
	assert(thermal_compute_pwm(&st, 1, 61.0) == 148);
	assert(thermal_compute_pwm(&st, 1, 72.0) == 220);
	assert(st.pwm_pct == 86);
	assert(st.thermal_failsafe == 0);
	assert(thermal_compute_pwm(&st, 1, 75.0) == 255);
	assert(st.thermal_failsafe == 1);

	/* 3. MAX curve: always 255 (100%) */
	thermal_init(&st);
	st.profile = FAN_PROFILE_MAX;
	assert(thermal_compute_pwm(&st, 1, 30.0) == 255);
	assert(st.pwm_pct == 100);
	assert(st.thermal_failsafe == 0);

	/* 4. Sensor failure / NaN / Inf / out-of-range -> immediate fail-safe 255 */
	thermal_init(&st);
	st.profile = FAN_PROFILE_QUIET;
	assert(thermal_compute_pwm(&st, 0, 30.0) == 255);
	assert(st.thermal_failsafe == 1);
	assert(thermal_compute_pwm(&st, 1, NAN) == 255);
	assert(st.thermal_failsafe == 1);
	assert(thermal_compute_pwm(&st, 1, INFINITY) == 255);
	assert(st.thermal_failsafe == 1);
	assert(thermal_compute_pwm(&st, 1, 160.0) == 255);
	assert(st.thermal_failsafe == 1);
	/* Recovers cleanly once a valid reading returns */
	assert(thermal_compute_pwm(&st, 1, 40.0) == 76);
	assert(st.thermal_failsafe == 0);
}

static void test_sysfs_and_shutdown_failsafe(void)
{
	char tmpl[] = "/tmp/w1700k-therm-hwmon-XXXXXX";
	char *root = mkdtemp(tmpl);

	assert(root != NULL);
	char hdir[256], p_name[300], p_en[300], p_pwm[300];

	snprintf(hdir, sizeof(hdir), "%s/hwmon0", root);
	assert(mkdir(hdir, 0755) == 0);
	snprintf(p_name, sizeof(p_name), "%s/name", hdir);
	snprintf(p_en, sizeof(p_en), "%s/pwm1_enable", hdir);
	snprintf(p_pwm, sizeof(p_pwm), "%s/pwm1", hdir);
	write_str(p_name, "nct7802\n");
	write_str(p_en, "2\n");
	write_str(p_pwm, "128\n");

	struct thermal_state st;

	thermal_init(&st);
	thermal_step_fan(&st, root, 1, 38.0);
	assert(read_int(p_en) == 1);
	assert(read_int(p_pwm) == 102);
	assert(st.orig_pwm_enable == 2);

	/* Switch to quiet -> immediate pwm 76 */
	thermal_set_config(&st, root, FAN_PROFILE_QUIET, 0, 1, 38.0);
	assert(read_int(p_pwm) == 76);

	/* Shutdown must write 255 FIRST and restore original pwm1_enable=2 (hardware auto) */
	thermal_shutdown(&st, root);
	assert(read_int(p_pwm) == 255);
	assert(read_int(p_en) == 2);

	/* If original pwm1_enable was 1 (manual), shutdown still leaves pwm1=255 (never stuck low!) */
	write_str(p_en, "1\n");
	write_str(p_pwm, "80\n");
	thermal_init(&st);
	thermal_set_config(&st, root, FAN_PROFILE_QUIET, 0, 1, 38.0);
	assert(read_int(p_pwm) == 76);
	thermal_shutdown(&st, root);
	assert(read_int(p_pwm) == 255);
	assert(read_int(p_en) == 1);

	unlink(p_name);
	unlink(p_en);
	unlink(p_pwm);
	rmdir(hdir);
	rmdir(root);
}

static void test_conf_and_json_validation(void)
{
	char tmpl[] = "/tmp/w1700k-therm-cfg-XXXXXX";
	char *dir = mkdtemp(tmpl);

	assert(dir != NULL);
	char etc_p[256], run_p[256];

	snprintf(etc_p, sizeof(etc_p), "%s/etc-thermal.conf", dir);
	snprintf(run_p, sizeof(run_p), "%s/run/thermal.conf", dir);
	write_str(etc_p, "# comment\nFAN_PROFILE=quiet\nIDLE_RADIO_SLEEP_S=120\n");

	struct thermal_state st;

	thermal_init(&st);
	thermal_load_conf(&st, etc_p, run_p);
	assert(st.profile == FAN_PROFILE_QUIET);
	assert(st.idle_sleep_s == 120);

	assert(thermal_write_run_conf(run_p, FAN_PROFILE_MAX, 300) == 0);
	thermal_load_conf(&st, etc_p, run_p);
	assert(st.profile == FAN_PROFILE_MAX);
	assert(st.idle_sleep_s == 300);

	/* Strict POST /api/thermal JSON parsing */
	int hp = 0, hi = 0, idle = -1;
	enum fan_profile prof = FAN_PROFILE_AUTO;
	char err[128] = "";

	assert(thermal_parse_request_json("{\"profile\":\"quiet\"}", &hp, &prof, &hi, &idle, err, sizeof(err)) == 0);
	assert(hp == 1 && prof == FAN_PROFILE_QUIET && hi == 0);

	assert(thermal_parse_request_json("{\"idle_sleep_s\":0}", &hp, &prof, &hi, &idle, err, sizeof(err)) == 0);
	assert(hp == 0 && hi == 1 && idle == 0);

	assert(thermal_parse_request_json("{\"profile\":\"max\",\"idle_sleep_s\":3600}", &hp, &prof, &hi, &idle, err, sizeof(err)) == 0);
	assert(hp == 1 && prof == FAN_PROFILE_MAX && hi == 1 && idle == 3600);

	const char *bad_json[] = {
		"",
		"{}",
		"[]",
		"{\"profile\":\"turbo\"}",
		"{\"profile\":\"auto;id\"}",
		"{\"idle_sleep_s\":-1}",
		"{\"idle_sleep_s\":3601}",
		"{\"idle_sleep_s\":10.5}",
		"{\"idle_sleep_s\":\"10\"}",
		"{\"idle_sleep_s\":01}",
		"{\"idle_sleep_s\":true}",
		"{\"profile\":\"auto\",\"profile\":\"max\"}",
		"{\"profile\":\"auto\",\"extra\":1}",
		"{\"profile\":\"auto\"} trailing",
	};
	for (size_t i = 0; i < sizeof(bad_json) / sizeof(bad_json[0]); i++) {
		assert(thermal_parse_request_json(bad_json[i], &hp, &prof, &hi, &idle, err, sizeof(err)) == -1);
	}

	unlink(run_p);
	char run_dir[256];

	snprintf(run_dir, sizeof(run_dir), "%s/run", dir);
	rmdir(run_dir);
	unlink(etc_p);
	rmdir(dir);
}

static void test_eco_idle_state_machine(void)
{
	char tmpl[] = "/tmp/w1700k-therm-eco-XXXXXX";
	char *dir = mkdtemp(tmpl);

	assert(dir != NULL);
	char state_p[256], warm_p[280], log_p[256], reset_p[256];

	snprintf(state_p, sizeof(state_p), "%s/state.json", dir);
	snprintf(warm_p, sizeof(warm_p), "%s.warm", state_p);
	snprintf(log_p, sizeof(log_p), "%s/reset.log", dir);
	snprintf(reset_p, sizeof(reset_p), "%s/mock-reset.sh", dir);

	char script[512];

	snprintf(script, sizeof(script), "#!/bin/sh\necho \"$*\" >> '%s'\nexit 0\n", log_p);
	write_str(reset_p, script);
	assert(chmod(reset_p, 0755) == 0);
	write_str(warm_p, "{\"loaded\":true}\n");
	write_str(state_p, "{\"loaded\":true}\n");

	struct thermal_state st;

	thermal_init(&st);
	/* Default idle_sleep_s == 0 -> never resets */
	thermal_eco_tick(&st, 0, 0, state_p, reset_p, "/dev/fake-sdr", 1000u);
	thermal_eco_tick(&st, 0, 0, state_p, reset_p, "/dev/fake-sdr", 999999u);
	assert(st.radio_eco_sleep == 0);
	assert(access(log_p, F_OK) != 0);

	/* Enable 5s eco-idle while active -> never resets while radio is active */
	st.idle_sleep_s = 5;
	thermal_eco_tick(&st, 1, 0, state_p, reset_p, "/dev/fake-sdr", 10000u);
	thermal_eco_tick(&st, 1, 0, state_p, reset_p, "/dev/fake-sdr", 20000u);
	assert(st.idle_since_ms == 0u);
	assert(st.radio_eco_sleep == 0);

	/* Go idle at t=25000 -> at t=29000 (4s < 5s) still not reset */
	thermal_eco_tick(&st, 0, 0, state_p, reset_p, "/dev/fake-sdr", 25000u);
	thermal_eco_tick(&st, 0, 0, state_p, reset_p, "/dev/fake-sdr", 29000u);
	assert(st.reset_active == 0);
	assert(st.radio_eco_sleep == 0);

	/* At t=30000 (5s elapsed) -> launches mock reset via execv */
	thermal_eco_tick(&st, 0, 0, state_p, reset_p, "/dev/fake-sdr", 30000u);
	assert(st.reset_active == 1);
	for (int i = 0; i < 50 && st.reset_active; i++) {
		usleep(20000);
		thermal_eco_tick(&st, 0, 0, state_p, reset_p, "/dev/fake-sdr", 30100u + (uint64_t)i * 20u);
	}
	assert(st.reset_active == 0);
	assert(st.radio_eco_sleep == 1);
	assert(access(warm_p, F_OK) != 0);
	assert(access(state_p, F_OK) != 0);
	assert(access(log_p, F_OK) == 0);

	/* Active radio immediately clears radio_eco_sleep */
	thermal_eco_tick(&st, 1, 0, state_p, reset_p, "/dev/fake-sdr", 35000u);
	assert(st.radio_eco_sleep == 0);
	assert(st.radio_loaded == 1);

	/* Verify thermal_abort_reset() cleanly kills & reaps an in-flight reset child */
	char slow_p[256];

	snprintf(slow_p, sizeof(slow_p), "%s/slow-reset.sh", dir);
	write_str(slow_p, "#!/bin/sh\nsleep 10\nexit 0\n");
	assert(chmod(slow_p, 0755) == 0);
	thermal_eco_tick(&st, 0, 0, state_p, slow_p, "/dev/fake-sdr", 40000u);
	thermal_eco_tick(&st, 0, 0, state_p, slow_p, "/dev/fake-sdr", 46000u);
	assert(st.reset_active == 1);
	thermal_abort_reset(&st);
	assert(st.reset_active == 0);
	assert(st.reset_pid == -1);
	unlink(slow_p);

	unlink(log_p);
	unlink(reset_p);
	unlink(warm_p);
	rmdir(dir);
}

int main(void)
{
	test_curves_and_hysteresis();
	test_sysfs_and_shutdown_failsafe();
	test_conf_and_json_validation();
	test_eco_idle_state_machine();
	puts("thermal_check: ALL PASS");
	return 0;
}
