// SPDX-License-Identifier: MIT
/*
 * ASAN + UBSAN unit test harness and CLI evaluator for services/common/src/cal.{h,c}.
 *
 * Usage:
 *   cal_check                                       # run full C unit test suite
 *   cal_check eval <cal.json> <band> <freq> <lna> <lpf>  # print lookup result for cross-check
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cal.h"

static void assert_near(double a, double b, double tol, const char *label)
{
	if (!isfinite(a) || !isfinite(b) || fabs(a - b) > tol) {
		fprintf(stderr, "FAIL %s: got %.9f expected %.9f (tol %.9f)\n", label, a, b, tol);
		exit(1);
	}
}

static void write_tmp(const char *path, const char *data, size_t len)
{
	FILE *f = fopen(path, "wb");

	assert(f != NULL);
	assert(fwrite(data, 1, len, f) == len);
	assert(fclose(f) == 0);
}

static void test_exact_and_interpolation(void)
{
	/* Intentionally unsorted points & optional metadata fields. */
	const char *json =
		"{"
		"  \"version\": 1,"
		"  \"notes\": \"synthetic test profile\","
		"  \"bands\": {"
		"    \"0\": ["
		"      {\"freq_mhz\": 2472.0, \"lna\": 4, \"lpf\": 9, \"dbfs_to_dbm\": -12.0},"
		"      {\"freq_mhz\": 2412.0, \"lna\": 4, \"lpf\": 9, \"dbfs_to_dbm\": -13.0},"
		"      {\"freq_mhz\": 2442.0, \"lna\": 4, \"lpf\": 9, \"dbfs_to_dbm\": -12.4},"
		"      {\"freq_mhz\": 2442.0, \"lna\": 2, \"lpf\": 9, \"dbfs_to_dbm\": -1.0}"
		"    ],"
		"    \"1\": ["
		"      {\"freq_mhz\": 5180, \"lna\": 4, \"lpf\": 9, \"dbfs_to_dbm\": -11.0},"
		"      {\"freq_mhz\": 5825, \"lna\": 4, \"lpf\": 9, \"dbfs_to_dbm\": -9.0}"
		"    ]"
		"  }"
		"}";

	w1700k_cal_t cal;
	char err[256] = "";

	w1700k_cal_init(&cal);
	assert(w1700k_cal_parse(&cal, json, strlen(json), err, sizeof(err)) == 0);
	assert(cal.calibrated == 1);
	assert(cal.version == 1);
	assert(cal.count[0] == 4u);
	assert(cal.count[1] == 2u);
	assert(cal.count[2] == 0u);

	double off = 0.0;
	int exact = -1;

	/* Exact points */
	assert(w1700k_cal_lookup(&cal, 0, 2412.0, 4, 9, 1, &off, &exact) == 0);
	assert(exact == 1);
	assert_near(off, -13.0, 1e-12, "b0 exact low");

	assert(w1700k_cal_lookup(&cal, 0, 2442.0, 4, 9, 1, &off, &exact) == 0);
	assert(exact == 1);
	assert_near(off, -12.4, 1e-12, "b0 exact mid");

	assert(w1700k_cal_lookup(&cal, 0, 2472.0, 4, 9, 1, &off, &exact) == 0);
	assert(exact == 1);
	assert_near(off, -12.0, 1e-12, "b0 exact high");

	/* Linear interpolation midpoints */
	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, 2427.0, 4, 9, &off) == 0);
	assert_near(off, -12.7, 1e-12, "b0 interp low-mid");

	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, 2457.0, 4, 9, &off) == 0);
	assert_near(off, -12.2, 1e-12, "b0 interp mid-high");

	/* Edge clamping */
	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, 2350.0, 4, 9, &off) == 0);
	assert_near(off, -13.0, 1e-12, "b0 clamp low");

	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, 2520.0, 4, 9, &off) == 0);
	assert_near(off, -12.0, 1e-12, "b0 clamp high");

	/* Band 1 interpolation */
	assert(w1700k_cal_dbfs_to_dbm(&cal, 1, 5502.5, 4, 9, &off) == 0);
	assert_near(off, -10.0, 1e-12, "b1 interp midpoint");

	/* Nearest-rung fallback: (3, 9) is absent in band 0; (4, 9) has gain 42.3, (2, 9) has 30.9,
	 * target (3, 9) has gain 36.7 -> |36.7 - 42.3| = 5.6 < |36.7 - 30.9| = 5.8 -> picks (4, 9)! */
	assert(w1700k_cal_lookup(&cal, 0, 2442.0, 3, 9, 0, &off, &exact) == -1);
	assert(w1700k_cal_lookup(&cal, 0, 2442.0, 3, 9, 1, &off, &exact) == 0);
	assert(exact == 0);
	assert_near(off, -12.4 + 5.6, 1e-12, "b0 fallback (3,9) from (4,9)");

	/* Fallback with LPF delta: (2, 5) picks (2, 9) with delta_gain = -8.0 -> -1.0 + 8.0 = +7.0 */
	assert(w1700k_cal_lookup(&cal, 0, 2442.0, 2, 5, 1, &off, &exact) == 0);
	assert(exact == 0);
	assert_near(off, 7.0, 1e-12, "b0 fallback (2,5) from (2,9)");

	/* Empty band 2 returns -1 */
	assert(w1700k_cal_dbfs_to_dbm(&cal, 2, 6500.0, 4, 9, &off) == -1);

	/* Invalid lookup arguments */
	assert(w1700k_cal_dbfs_to_dbm(&cal, -1, 2442.0, 4, 9, &off) == -1);
	assert(w1700k_cal_dbfs_to_dbm(&cal, 3, 2442.0, 4, 9, &off) == -1);
	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, NAN, 4, 9, &off) == -1);
	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, INFINITY, 4, 9, &off) == -1);
	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, 2442.0, -1, 9, &off) == -1); /* AGC */
	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, 2442.0, 5, 9, &off) == -1);
	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, 2442.0, 4, 10, &off) == -1);
	assert(w1700k_cal_dbfs_to_dbm(NULL, 0, 2442.0, 4, 9, &off) == -1);

	w1700k_cal_free(&cal);
	assert(cal.calibrated == 0);
	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, 2442.0, 4, 9, &off) == -1);
}

static void test_malformed_and_bounds(void)
{
	const char *bad_cases[] = {
		"",
		"   ",
		"{}",
		"[]",
		"{\"version\":1}",
		"{\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}",
		"{\"version\":2,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}",
		"{\"version\":1.0,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}",
		"{\"version\":1,\"bands\":{}}",
		"{\"version\":1,\"bands\":{\"0\":[]}}",
		"{\"version\":1,\"bands\":{\"3\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":NaN}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":Infinity}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-Infinity}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-150.1}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":50.1}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":0,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":-2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":5,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":-1,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4.5,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":10,\"dbfs_to_dbm\":-12}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12},{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-11}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12}]}} trailing",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12,}]}}",
		"{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":012}]}}",
		"{\"version\":1,\"extra\":\"\\x01\",\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}",
		"{\"version\":1,\"extra\":\"bad\nline\",\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}",
		"{\"version\":1,\"extra\":[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]],\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}",
	};

	w1700k_cal_t cal;
	char err[256];

	w1700k_cal_init(&cal);
	for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
		err[0] = '\0';
		int rc = w1700k_cal_parse(&cal, bad_cases[i], strlen(bad_cases[i]), err, sizeof(err));

		if (rc == 0) {
			fprintf(stderr, "FAIL bad_case[%zu] unexpectedly succeeded: %s\n", i, bad_cases[i]);
			exit(1);
		}
		assert(cal.calibrated == 0);
		assert(err[0] != '\0');
	}

	/* Embedded NUL byte must be rejected */
	const char with_nul[] = "{\"version\":1,\0\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-12}]}}";

	assert(w1700k_cal_parse(&cal, with_nul, sizeof(with_nul) - 1u, err, sizeof(err)) == -1);
	assert(cal.calibrated == 0);

	/* Boundary offsets (-150.0 and +50.0) must be accepted */
	const char *edge_ok =
		"{\"version\":1,\"bands\":{\"0\":["
		"{\"freq_mhz\":1.0,\"lna\":0,\"lpf\":0,\"dbfs_to_dbm\":-150.0},"
		"{\"freq_mhz\":20000.0,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":50.0}"
		"]}}";

	assert(w1700k_cal_parse(&cal, edge_ok, strlen(edge_ok), err, sizeof(err)) == 0);
	assert(cal.calibrated == 1);
	w1700k_cal_free(&cal);
}

static void test_files_and_search_order(void)
{
	char tmpl[] = "/tmp/w1700k-cal-test-XXXXXX";
	char *dir = mkdtemp(tmpl);

	assert(dir != NULL);

	char p_exp[256], p_env[256], p_etc[256], p_run[256], p_big[256], p_miss[256];

	snprintf(p_exp, sizeof(p_exp), "%s/exp.json", dir);
	snprintf(p_env, sizeof(p_env), "%s/env.json", dir);
	snprintf(p_etc, sizeof(p_etc), "%s/etc.json", dir);
	snprintf(p_run, sizeof(p_run), "%s/run.json", dir);
	snprintf(p_big, sizeof(p_big), "%s/big.json", dir);
	snprintf(p_miss, sizeof(p_miss), "%s/does-not-exist.json", dir);

	const char *j_exp = "{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-10.0}]}}";
	const char *j_env = "{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-20.0}]}}";
	const char *j_etc = "{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-30.0}]}}";
	const char *j_run = "{\"version\":1,\"bands\":{\"0\":[{\"freq_mhz\":2442,\"lna\":4,\"lpf\":9,\"dbfs_to_dbm\":-40.0}]}}";

	write_tmp(p_exp, j_exp, strlen(j_exp));
	write_tmp(p_env, j_env, strlen(j_env));
	write_tmp(p_etc, j_etc, strlen(j_etc));
	write_tmp(p_run, j_run, strlen(j_run));

	w1700k_cal_t cal;
	char err[256];
	double off = 0.0;

	w1700k_cal_init(&cal);

	/* 1. Missing default paths -> graceful uncalibrated fallback (rc == 0, calibrated == 0) */
	assert(w1700k_cal_load_paths(&cal, NULL, NULL, p_miss, p_miss, err, sizeof(err)) == 0);
	assert(cal.calibrated == 0);
	assert(cal.path[0] == '\0');

	/* 2. Explicit missing path -> returns -1, calibrated == 0 */
	assert(w1700k_cal_load_paths(&cal, p_miss, NULL, p_etc, p_run, err, sizeof(err)) == -1);
	assert(cal.calibrated == 0);

	/* 3. Priority: explicit > env > etc > run */
	assert(w1700k_cal_load_paths(&cal, p_exp, p_env, p_etc, p_run, err, sizeof(err)) == 0);
	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, 2442.0, 4, 9, &off) == 0);
	assert_near(off, -10.0, 1e-12, "explicit priority");

	assert(w1700k_cal_load_paths(&cal, NULL, p_env, p_etc, p_run, err, sizeof(err)) == 0);
	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, 2442.0, 4, 9, &off) == 0);
	assert_near(off, -20.0, 1e-12, "env priority");

	assert(w1700k_cal_load_paths(&cal, NULL, NULL, p_etc, p_run, err, sizeof(err)) == 0);
	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, 2442.0, 4, 9, &off) == 0);
	assert_near(off, -30.0, 1e-12, "etc priority");

	assert(w1700k_cal_load_paths(&cal, NULL, NULL, p_miss, p_run, err, sizeof(err)) == 0);
	assert(w1700k_cal_dbfs_to_dbm(&cal, 0, 2442.0, 4, 9, &off) == 0);
	assert_near(off, -40.0, 1e-12, "run fallback");

	/* 4. Oversized file (> 64 KiB) rejected cleanly */
	size_t big_sz = W1700K_CAL_MAX_FILE_BYTES + 16u;
	char *big = malloc(big_sz);

	assert(big != NULL);
	memset(big, ' ', big_sz);
	memcpy(big, j_exp, strlen(j_exp));
	write_tmp(p_big, big, big_sz);
	free(big);
	assert(w1700k_cal_load_file(&cal, p_big, err, sizeof(err)) == -1);
	assert(cal.calibrated == 0);

	/* 5. Directory path rejected cleanly */
	assert(w1700k_cal_load_file(&cal, dir, err, sizeof(err)) == -1);
	assert(cal.calibrated == 0);

	w1700k_cal_free(&cal);
	unlink(p_exp);
	unlink(p_env);
	unlink(p_etc);
	unlink(p_run);
	unlink(p_big);
	rmdir(dir);
}

int main(int argc, char **argv)
{
	if (argc == 7 && strcmp(argv[1], "eval") == 0) {
		w1700k_cal_t cal;
		char err[256] = "";

		w1700k_cal_init(&cal);
		if (w1700k_cal_load_file(&cal, argv[2], err, sizeof(err)) < 0) {
			fprintf(stderr, "LOAD_ERR: %s\n", err);
			w1700k_cal_free(&cal);
			return 2;
		}
		int band = atoi(argv[3]);
		double freq = strtod(argv[4], NULL);
		int lna = atoi(argv[5]);
		int lpf = atoi(argv[6]);
		double off = 0.0;
		int exact = 0;

		if (w1700k_cal_lookup(&cal, band, freq, lna, lpf, 1, &off, &exact) == 0)
			printf("OK %.12f %d\n", off, exact);
		else
			printf("NONE\n");
		w1700k_cal_free(&cal);
		return 0;
	}

	test_exact_and_interpolation();
	test_malformed_and_bounds();
	test_files_and_search_order();
	puts("cal_check: ALL PASS");
	return 0;
}
