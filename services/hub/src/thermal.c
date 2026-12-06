// SPDX-License-Identifier: MIT
/*
 * Thermal-aware PWM fan controller (nct7802) and opt-in MT7996 eco-idle auto-sleep.
 */
#define _GNU_SOURCE
#include "thermal.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

void thermal_init(struct thermal_state *st)
{
	if (!st)
		return;
	memset(st, 0, sizeof(*st));
	st->profile = FAN_PROFILE_AUTO;
	st->idle_sleep_s = 0;
	st->pwm = THERMAL_PWM_MAX;
	st->pwm_pct = 100;
	st->last_written_pwm = -1;
	st->reset_pid = -1;
}

const char *thermal_profile_name(enum fan_profile p)
{
	switch (p) {
	case FAN_PROFILE_QUIET: return "quiet";
	case FAN_PROFILE_MAX:   return "max";
	case FAN_PROFILE_AUTO:
	default:                return "auto";
	}
}

int thermal_parse_profile(const char *s, enum fan_profile *out)
{
	if (!s || !out)
		return -1;
	if (strcmp(s, "auto") == 0) {
		*out = FAN_PROFILE_AUTO;
		return 0;
	}
	if (strcmp(s, "quiet") == 0) {
		*out = FAN_PROFILE_QUIET;
		return 0;
	}
	if (strcmp(s, "max") == 0) {
		*out = FAN_PROFILE_MAX;
		return 0;
	}
	return -1;
}

int thermal_pwm_to_pct(int pwm)
{
	if (pwm <= 0)
		return 0;
	if (pwm >= THERMAL_PWM_MAX)
		return 100;
	return (pwm * 100 + 127) / THERMAL_PWM_MAX;
}

/* ---- Small file helpers (sysfs & thermal.conf) ----------------------------------------------- */

static size_t read_small(const char *path, char *buf, size_t cap)
{
	if (!path || !*path || !buf || cap < 2u)
		return 0u;
	FILE *f = fopen(path, "rb");

	if (!f)
		return 0u;
	size_t n = fread(buf, 1, cap - 1u, f);

	fclose(f);
	buf[n] = '\0';
	return n;
}

static void trim_ws(char *s)
{
	size_t n = strlen(s);

	while (n > 0u && isspace((unsigned char)s[n - 1u]))
		s[--n] = '\0';
	size_t lead = 0u;

	while (s[lead] && isspace((unsigned char)s[lead]))
		lead++;
	if (lead > 0u)
		memmove(s, s + lead, n - lead + 1u);
}

static int read_int_file(const char *path, int *out)
{
	char buf[64];

	if (read_small(path, buf, sizeof(buf)) == 0u)
		return 0;
	char *end = NULL;

	errno = 0;
	long v = strtol(buf, &end, 10);

	if (end == buf || errno == ERANGE)
		return 0;
	while (*end && isspace((unsigned char)*end))
		end++;
	if (*end != '\0' || v < INT_MIN || v > INT_MAX)
		return 0;
	*out = (int)v;
	return 1;
}

static int write_int_file(const char *path, int val)
{
	int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);

	if (fd < 0)
		return -1;
	char buf[32];
	int len = snprintf(buf, sizeof(buf), "%d\n", val);
	int rc = -1;

	if (len > 0 && (size_t)len < sizeof(buf)) {
		ssize_t w = write(fd, buf, (size_t)len);

		if (w == (ssize_t)len)
			rc = 0;
	}
	if (close(fd) != 0)
		rc = -1;
	return rc;
}

static int find_nct7802_dir(const char *hwmon_dir, char *out_dir, size_t cap)
{
	if (!hwmon_dir || !*hwmon_dir || !out_dir || cap < 2u)
		return 0;
	DIR *dir = opendir(hwmon_dir);

	if (!dir)
		return 0;
	int found = 0;
	struct dirent *de;

	while ((de = readdir(dir)) != NULL) {
		if (strncmp(de->d_name, "hwmon", 5) != 0)
			continue;
		char path[512], name[64];

		if (snprintf(path, sizeof(path), "%s/%s/name", hwmon_dir, de->d_name) >= (int)sizeof(path))
			continue;
		if (read_small(path, name, sizeof(name)) == 0u)
			continue;
		trim_ws(name);
		if (strcmp(name, "nct7802") != 0)
			continue;
		if (snprintf(out_dir, cap, "%s/%s", hwmon_dir, de->d_name) < (int)cap)
			found = 1;
		break;
	}
	closedir(dir);
	return found;
}

/* ---- Config file loading & atomic writing ---------------------------------------------------- */

static void load_one_conf(struct thermal_state *st, const char *path)
{
	if (!path || !*path)
		return;
	FILE *f = fopen(path, "r");

	if (!f)
		return;
	char line[256];

	while (fgets(line, sizeof(line), f)) {
		trim_ws(line);
		if (!line[0] || line[0] == '#')
			continue;
		char *eq = strchr(line, '=');

		if (!eq)
			continue;
		*eq = '\0';
		char *k = line;
		char *v = eq + 1;

		trim_ws(k);
		trim_ws(v);
		/* Strip optional matching quotes */
		size_t vlen = strlen(v);

		if (vlen >= 2u && ((v[0] == '"' && v[vlen - 1u] == '"') ||
				   (v[0] == '\'' && v[vlen - 1u] == '\''))) {
			v[vlen - 1u] = '\0';
			v++;
		}
		if (strcmp(k, "FAN_PROFILE") == 0) {
			enum fan_profile p;

			if (thermal_parse_profile(v, &p) == 0)
				st->profile = p;
		} else if (strcmp(k, "IDLE_RADIO_SLEEP_S") == 0) {
			char *end = NULL;

			errno = 0;
			long secs = strtol(v, &end, 10);

			if (end != v && *end == '\0' && errno != ERANGE &&
			    secs >= 0l && secs <= (long)THERMAL_IDLE_SLEEP_MAX_S)
				st->idle_sleep_s = (int)secs;
		}
	}
	fclose(f);
}

void thermal_load_conf(struct thermal_state *st, const char *etc_path, const char *run_path)
{
	if (!st)
		return;
	st->profile = FAN_PROFILE_AUTO;
	st->idle_sleep_s = 0;
	load_one_conf(st, etc_path);
	load_one_conf(st, run_path);
}

int thermal_write_run_conf(const char *run_path, enum fan_profile profile, int idle_sleep_s)
{
	if (!run_path || !*run_path || idle_sleep_s < 0 || idle_sleep_s > THERMAL_IDLE_SLEEP_MAX_S)
		return -1;

	/* Create parent directory if missing (single level, e.g. /run/w1700k-hub). */
	char dir[PATH_MAX];
	const char *slash = strrchr(run_path, '/');

	if (slash && slash > run_path) {
		size_t dlen = (size_t)(slash - run_path);

		if (dlen < sizeof(dir)) {
			memcpy(dir, run_path, dlen);
			dir[dlen] = '\0';
			(void)mkdir(dir, 0755);
		}
	}

	char tmp[PATH_MAX];

	if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", run_path, (long)getpid()) >= (int)sizeof(tmp))
		return -1;
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	if (fd < 0)
		return -1;
	char buf[128];
	int len = snprintf(buf, sizeof(buf), "FAN_PROFILE=%s\nIDLE_RADIO_SLEEP_S=%d\n",
			   thermal_profile_name(profile), idle_sleep_s);
	int ok = 0;

	if (len > 0 && (size_t)len < sizeof(buf)) {
		ssize_t w = write(fd, buf, (size_t)len);

		if (w == (ssize_t)len)
			ok = 1;
	}
	if (close(fd) != 0)
		ok = 0;
	if (!ok || rename(tmp, run_path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

/* ---- Strict flat JSON parser for POST /api/thermal ------------------------------------------- */

static void skip_ws(const char **p)
{
	while (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n')
		(*p)++;
}

static int parse_flat_string(const char **p, char *out, size_t cap)
{
	skip_ws(p);
	if (**p != '"')
		return -1;
	(*p)++;
	size_t o = 0u;

	while (**p && **p != '"') {
		unsigned char ch = (unsigned char)**p;

		if (ch < 0x20u || ch == '\\')
			return -1;
		if (o + 1u >= cap)
			return -1;
		out[o++] = (char)ch;
		(*p)++;
	}
	if (**p != '"')
		return -1;
	(*p)++;
	out[o] = '\0';
	return 0;
}

static int parse_flat_nonneg_int(const char **p, int max_val, int *out)
{
	skip_ws(p);
	if (!isdigit((unsigned char)**p))
		return -1;
	if (**p == '0' && isdigit((unsigned char)(*p)[1]))
		return -1;
	long v = 0;

	while (isdigit((unsigned char)**p)) {
		v = v * 10l + (long)(**p - '0');
		if (v > (long)max_val)
			return -1;
		(*p)++;
	}
	if (**p == '.' || **p == 'e' || **p == 'E')
		return -1;
	*out = (int)v;
	return 0;
}

int thermal_parse_request_json(const char *body,
			       int *have_profile, enum fan_profile *out_profile,
			       int *have_idle, int *out_idle_s,
			       char *err, size_t err_cap)
{
	*have_profile = 0;
	*have_idle = 0;
	if (!body) {
		snprintf(err, err_cap, "empty request body");
		return -1;
	}
	const char *p = body;

	skip_ws(&p);
	if (*p != '{') {
		snprintf(err, err_cap, "expected JSON object");
		return -1;
	}
	p++;
	skip_ws(&p);
	if (*p == '}') {
		snprintf(err, err_cap, "specify profile and/or idle_sleep_s");
		return -1;
	}

	for (;;) {
		char key[32];

		if (parse_flat_string(&p, key, sizeof(key)) < 0) {
			snprintf(err, err_cap, "invalid JSON key");
			return -1;
		}
		skip_ws(&p);
		if (*p != ':') {
			snprintf(err, err_cap, "expected ':'");
			return -1;
		}
		p++;
		if (strcmp(key, "profile") == 0) {
			if (*have_profile) {
				snprintf(err, err_cap, "duplicate profile key");
				return -1;
			}
			char val[16];

			if (parse_flat_string(&p, val, sizeof(val)) < 0 ||
			    thermal_parse_profile(val, out_profile) < 0) {
				snprintf(err, err_cap, "profile must be auto, quiet, or max");
				return -1;
			}
			*have_profile = 1;
		} else if (strcmp(key, "idle_sleep_s") == 0) {
			if (*have_idle) {
				snprintf(err, err_cap, "duplicate idle_sleep_s key");
				return -1;
			}
			if (parse_flat_nonneg_int(&p, THERMAL_IDLE_SLEEP_MAX_S, out_idle_s) < 0) {
				snprintf(err, err_cap, "idle_sleep_s must be integer 0..3600");
				return -1;
			}
			*have_idle = 1;
		} else {
			snprintf(err, err_cap, "unknown key '%s'", key);
			return -1;
		}
		skip_ws(&p);
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p == '}') {
			p++;
			break;
		}
		snprintf(err, err_cap, "expected ',' or '}'");
		return -1;
	}
	skip_ws(&p);
	if (*p != '\0') {
		snprintf(err, err_cap, "trailing data after JSON object");
		return -1;
	}
	if (!*have_profile && !*have_idle) {
		snprintf(err, err_cap, "specify profile and/or idle_sleep_s");
		return -1;
	}
	return 0;
}

/* ---- Smooth Hysteresis PWM Curve & Fail-Safe Logic ------------------------------------------- */

static int round_clamp_pwm(double v)
{
	int iv = (int)(v + 0.5);

	if (iv < 0)
		return 0;
	if (iv > THERMAL_PWM_MAX)
		return THERMAL_PWM_MAX;
	return iv;
}

int thermal_compute_pwm(struct thermal_state *st, int have_temp, double temp_c)
{
	if (!st)
		return THERMAL_PWM_MAX;

	/* Fail-safe: missing/faulted sensor or non-finite reading -> immediate 100% PWM! */
	if (!have_temp || !isfinite(temp_c) || temp_c < -40.0 || temp_c > 140.0) {
		st->thermal_failsafe = 1;
		st->have_eff_temp = 0;
		st->pwm = THERMAL_PWM_MAX;
		st->pwm_pct = 100;
		return st->pwm;
	}

	/* Emergency thermal override (>= 75 C) with 3 C release hysteresis (<= 72 C). */
	if (temp_c >= THERMAL_EMERGENCY_C) {
		st->emergency_latched = 1;
	} else if (st->emergency_latched && temp_c <= THERMAL_EMERGENCY_CLEAR_C) {
		st->emergency_latched = 0;
	}

	if (st->emergency_latched) {
		st->thermal_failsafe = 1;
		st->have_eff_temp = 1;
		st->eff_temp_c = temp_c;
		st->pwm = THERMAL_PWM_MAX;
		st->pwm_pct = 100;
		return st->pwm;
	}

	st->thermal_failsafe = 0;

	/* Downward hysteresis: track upward immediately, step downward only by >= 2.5 C. */
	if (!st->have_eff_temp) {
		st->have_eff_temp = 1;
		st->eff_temp_c = temp_c;
	} else if (temp_c >= st->eff_temp_c) {
		st->eff_temp_c = temp_c;
	} else if (st->eff_temp_c - temp_c >= THERMAL_HYSTERESIS_C) {
		st->eff_temp_c = temp_c;
	}

	double t = st->eff_temp_c;
	int pwm = THERMAL_PWM_MAX;

	if (st->profile == FAN_PROFILE_MAX) {
		pwm = THERMAL_PWM_MAX;
	} else if (st->profile == FAN_PROFILE_QUIET) {
		if (t <= 50.0) {
			pwm = THERMAL_PWM_QUIET_MIN;
		} else if (t <= 72.0) {
			double frac = (t - 50.0) / (72.0 - 50.0);

			pwm = round_clamp_pwm((double)THERMAL_PWM_QUIET_MIN +
					      frac * (double)(THERMAL_PWM_QUIET_HIGH - THERMAL_PWM_QUIET_MIN));
		} else {
			double frac = (t - 72.0) / (THERMAL_EMERGENCY_C - 72.0);

			pwm = round_clamp_pwm((double)THERMAL_PWM_QUIET_HIGH +
					      frac * (double)(THERMAL_PWM_MAX - THERMAL_PWM_QUIET_HIGH));
		}
	} else {
		/* FAN_PROFILE_AUTO */
		if (t <= 45.0) {
			pwm = THERMAL_PWM_AUTO_MIN;
		} else if (t <= 70.0) {
			double frac = (t - 45.0) / (70.0 - 45.0);

			pwm = round_clamp_pwm((double)THERMAL_PWM_AUTO_MIN +
					      frac * (double)(THERMAL_PWM_AUTO_HIGH - THERMAL_PWM_AUTO_MIN));
		} else {
			double frac = (t - 70.0) / (THERMAL_EMERGENCY_C - 70.0);

			pwm = round_clamp_pwm((double)THERMAL_PWM_AUTO_HIGH +
					      frac * (double)(THERMAL_PWM_MAX - THERMAL_PWM_AUTO_HIGH));
		}
	}

	st->pwm = pwm;
	st->pwm_pct = thermal_pwm_to_pct(pwm);
	return st->pwm;
}

static void apply_pwm_sysfs(struct thermal_state *st, const char *hwmon_dir)
{
	char dev_dir[512];

	if (!find_nct7802_dir(hwmon_dir, dev_dir, sizeof(dev_dir)))
		return;

	char p_en[544], p_pwm[544];

	if (snprintf(p_en, sizeof(p_en), "%s/pwm1_enable", dev_dir) >= (int)sizeof(p_en) ||
	    snprintf(p_pwm, sizeof(p_pwm), "%s/pwm1", dev_dir) >= (int)sizeof(p_pwm))
		return;

	if (!st->pwm_touched) {
		int orig = 0;

		if (read_int_file(p_en, &orig)) {
			st->have_orig_pwm_enable = 1;
			st->orig_pwm_enable = orig;
		}
	}

	if (st->pwm_applied && st->last_written_pwm == st->pwm)
		return;

	/* Switch nct7802 to manual PWM mode (1) before writing duty cycle. */
	if (write_int_file(p_en, 1) == 0)
		st->pwm_touched = 1;

	if (write_int_file(p_pwm, st->pwm) == 0) {
		st->pwm_touched = 1;
		st->pwm_applied = 1;
		st->last_written_pwm = st->pwm;
	} else {
		st->pwm_applied = 0;
	}
}

void thermal_step_fan(struct thermal_state *st, const char *hwmon_dir, int have_temp, double temp_c)
{
	if (!st)
		return;
	(void)thermal_compute_pwm(st, have_temp, temp_c);
	apply_pwm_sysfs(st, hwmon_dir);
}

void thermal_set_config(struct thermal_state *st, const char *hwmon_dir,
			enum fan_profile profile, int idle_sleep_s,
			int have_temp, double temp_c)
{
	if (!st)
		return;
	st->profile = profile;
	if (idle_sleep_s >= 0 && idle_sleep_s <= THERMAL_IDLE_SLEEP_MAX_S)
		st->idle_sleep_s = idle_sleep_s;
	/* Reset downward hysteresis so manual profile switch responds immediately. */
	st->have_eff_temp = 0;
	st->pwm_applied = 0;
	thermal_step_fan(st, hwmon_dir, have_temp, temp_c);
}

/* ---- Opt-in MT7996 Eco-Idle Auto-Sleep ------------------------------------------------------- */

static int state_file_looks_loaded(const char *state_file)
{
	if (!state_file || !*state_file)
		return 0;
	char buf[512];

	if (read_small(state_file, buf, sizeof(buf)) == 0u)
		return 0;
	return strstr(buf, "\"loaded\":true") != NULL || strstr(buf, "\"loaded\": true") != NULL;
}

static int warm_file_exists(const char *state_file)
{
	char warm[PATH_MAX];

	if (!state_file || !*state_file)
		return 0;
	if (snprintf(warm, sizeof(warm), "%s.warm", state_file) >= (int)sizeof(warm))
		return 0;
	return access(warm, F_OK) == 0;
}

static void clear_radio_state_files(const char *state_file)
{
	char warm[PATH_MAX];

	if (!state_file || !*state_file)
		return;
	if (snprintf(warm, sizeof(warm), "%s.warm", state_file) < (int)sizeof(warm))
		unlink(warm);
	unlink(state_file);
}

void thermal_abort_reset(struct thermal_state *st)
{
	if (!st || !st->reset_active)
		return;
	if (st->reset_pid > 0) {
		kill(-st->reset_pid, SIGKILL);
		int status = 0;

		while (waitpid(st->reset_pid, &status, 0) < 0 && errno == EINTR)
			;
		st->reset_pid = -1;
	}
	st->reset_active = 0;
}

void thermal_eco_tick(struct thermal_state *st, int radio_active, int job_active,
		      const char *state_file, const char *reset_bin, const char *radio_dev,
		      uint64_t now_ms)
{
	if (!st)
		return;

	/* Reap in-flight async reset subprocess first. */
	if (st->reset_active) {
		int status = 0;
		pid_t w = waitpid(st->reset_pid, &status, WNOHANG);

		if (w == st->reset_pid) {
			st->reset_pid = -1;
			st->reset_active = 0;
			if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && !radio_active) {
				clear_radio_state_files(state_file);
				st->radio_eco_sleep = 1;
				st->radio_loaded = 0;
			} else {
				st->next_reset_ms = now_ms + THERMAL_RESET_RETRY_MS;
			}
		} else if (now_ms >= st->reset_deadline_ms) {
			thermal_abort_reset(st);
			st->next_reset_ms = now_ms + THERMAL_RESET_RETRY_MS;
		}
		if (radio_active) {
			st->radio_eco_sleep = 0;
			st->radio_loaded = 1;
			st->idle_since_ms = 0u;
		}
		return;
	}

	if (radio_active) {
		st->radio_loaded = 1;
		st->radio_eco_sleep = 0;
		st->idle_since_ms = 0u;
		return;
	}

	if (!st->radio_loaded && !st->radio_eco_sleep) {
		if (warm_file_exists(state_file) || state_file_looks_loaded(state_file))
			st->radio_loaded = 1;
	}

	if (st->idle_sleep_s <= 0) {
		st->idle_since_ms = 0u;
		return;
	}

	if (st->idle_since_ms == 0u)
		st->idle_since_ms = now_ms;

	if (st->radio_eco_sleep || !st->radio_loaded || job_active)
		return;
	if (now_ms < st->next_reset_ms)
		return;
	uint64_t idle_ms = (now_ms >= st->idle_since_ms) ? (now_ms - st->idle_since_ms) : 0u;

	if (idle_ms < (uint64_t)st->idle_sleep_s * 1000ull)
		return;
	if (!reset_bin || !*reset_bin || access(reset_bin, X_OK) != 0) {
		st->next_reset_ms = now_ms + THERMAL_RESET_RETRY_MS;
		return;
	}

	const char *dev = (radio_dev && *radio_dev) ? radio_dev : THERMAL_RADIO_DEV_DEFAULT;
	pid_t pid = fork();

	if (pid < 0) {
		st->next_reset_ms = now_ms + THERMAL_RESET_RETRY_MS;
		return;
	}
	if (pid == 0) {
		setpgid(0, 0);
		signal(SIGPIPE, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		signal(SIGTERM, SIG_DFL);
		signal(SIGHUP, SIG_DFL);
		int dn = open("/dev/null", O_RDWR);

		if (dn >= 0) {
			if (dn != STDIN_FILENO)
				dup2(dn, STDIN_FILENO);
			if (dn != STDOUT_FILENO)
				dup2(dn, STDOUT_FILENO);
			if (dn != STDERR_FILENO)
				dup2(dn, STDERR_FILENO);
			if (dn > 2)
				close(dn);
		}
		char *argv[4] = { (char *)reset_bin, (char *)dev, "--reset", NULL };

		execv(reset_bin, argv);
		_exit(127);
	}
	(void)setpgid(pid, pid);
	st->reset_active = 1;
	st->reset_pid = pid;
	st->reset_deadline_ms = now_ms + THERMAL_RESET_TIMEOUT_MS;
}

void thermal_shutdown(struct thermal_state *st, const char *hwmon_dir)
{
	if (!st)
		return;
	thermal_abort_reset(st);

	if (!st->pwm_touched)
		return;

	char dev_dir[512];

	if (!find_nct7802_dir(hwmon_dir, dev_dir, sizeof(dev_dir)))
		return;

	char p_en[544], p_pwm[544];

	if (snprintf(p_en, sizeof(p_en), "%s/pwm1_enable", dev_dir) >= (int)sizeof(p_en) ||
	    snprintf(p_pwm, sizeof(p_pwm), "%s/pwm1", dev_dir) >= (int)sizeof(p_pwm))
		return;

	/* Fail-safe first: force 100% PWM so fan can never be left stuck low/off. */
	(void)write_int_file(p_pwm, THERMAL_PWM_MAX);
	/* If hardware auto (2) or disabled/full-speed (0) was originally active, restore it. */
	if (st->have_orig_pwm_enable && (st->orig_pwm_enable == 0 || st->orig_pwm_enable >= 2))
		(void)write_int_file(p_en, st->orig_pwm_enable);
	st->pwm = THERMAL_PWM_MAX;
	st->pwm_pct = 100;
}
