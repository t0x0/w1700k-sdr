// SPDX-License-Identifier: MIT
/*
 * ASAN+UBSAN C unit test harness for HUB-ID-01 front LED identify blink:
 *   - Monotonic ms expiry parsing & malformed / absurd-future file rejection
 *   - 60 s alternating bright RED / bright BLUE ticks (0.5 s / 2 x 0.25 s ticks)
 *     in BOTH LED_MODE=sdr and LED_MODE=tactical
 *   - Automatic expiry + stale-file unlink signal + normal LED look restoration
 *   - Early cancel (file unlinked) restoration
 *   - Physical paperclip key-slot press strictly prioritized above identify
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ledd.h"

static void test_parse_and_malformed(void)
{
	uint64_t until_ms = 0;
	struct led_identify id;
	int unlink_flag = 0;

	/* Valid monotonic ms values */
	assert(led_identify_parse("123456\n", &until_ms) == 1 && until_ms == 123456ULL);
	assert(led_identify_parse("  987654321  \r\n", &until_ms) == 1 && until_ms == 987654321ULL);
	assert(led_identify_parse("1", &until_ms) == 1 && until_ms == 1ULL);

	/* Malformed / rejected values */
	static const char *const bad[] = {
		"",
		"   \n",
		"0",
		"0\n",
		"-100",
		"-1\n",
		"abc",
		"12345abc",
		"12345 67890",
		"123.45",
		"99999999999999999999999999999",
	};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		until_ms = 42;
		assert(led_identify_parse(bad[i], &until_ms) == 0);
		memset(&id, 0, sizeof(id));
		unlink_flag = 0;
		assert(led_identify_update(&id, bad[i], 10000ULL, &unlink_flag) == 0);
		assert(id.active == 0 && unlink_flag == 1);
	}
	assert(led_identify_parse(NULL, &until_ms) == 0);

	/* Absurd far-future value (> 360 s ahead) rejected and flagged for unlink */
	memset(&id, 0, sizeof(id));
	unlink_flag = 0;
	assert(led_identify_update(&id, "999999999\n", 10000ULL, &unlink_flag) == 0);
	assert(id.active == 0 && unlink_flag == 1);

	/* Absent file (NULL) -> inactive, no unlink requested */
	memset(&id, 0, sizeof(id));
	unlink_flag = 1;
	assert(led_identify_update(&id, NULL, 10000ULL, &unlink_flag) == 0);
	assert(id.active == 0 && unlink_flag == 0);
}

static void verify_60s_blink_over_mode(enum led_mode mode)
{
	struct led_engine eng;
	struct led_identify id;
	struct led_status st = { .link = 1, .loaded = 1 }; /* green steady in sdr mode */
	struct led_look target;
	char buf[32];
	const uint64_t t0 = 50000ULL;
	const uint64_t until_ms = t0 + 60000ULL;
	int unlink_flag = 0;
	int red_ticks = 0, blue_ticks = 0, transitions = 0;
	int prev_blue = -1;

	memset(&id, 0, sizeof(id));
	led_engine_start(&eng, 0.0);
	target = (mode == LED_MODE_TACTICAL)
		? led_look_for_tactical(LED_TAC_SEARCHING)
		: led_look_for(&st);
	led_engine_show(&eng, &target, 10.0);

	snprintf(buf, sizeof(buf), "%llu\n", (unsigned long long)until_ms);

	/* Step 240 x 0.25 s ticks covering full 60 s window [t0, t0 + 60000) */
	for (int tick = 0; tick < 240; tick++) {
		uint64_t now_ms = t0 + (uint64_t)tick * 250ULL;
		double now_s = (double)now_ms / 1000.0;
		struct hsb base = led_engine_at(&eng, now_s);
		struct hsb out;
		struct led_levels lv;
		int expected_blue = ((tick / 2) & 1);
		int rem_s;

		assert(led_identify_update(&id, buf, now_ms, &unlink_flag) == 1);
		assert(unlink_flag == 0);
		rem_s = led_identify_remaining_s(&id, now_ms);
		assert(rem_s >= 1 && rem_s <= 60);

		out = led_identify_over(base, &id, now_ms);
		lv = hsb_to_levels(out);
		if (expected_blue) {
			assert(fabsf(out.h - 240.0f) < 1e-3f);
			assert(fabsf(out.s - 1.0f) < 1e-3f && fabsf(out.b - 1.0f) < 1e-3f);
			assert(lv.red == 0 && lv.green == 0 && lv.blue == 255 && lv.white == 0);
			blue_ticks++;
		} else {
			assert(fabsf(out.h - 0.0f) < 1e-3f);
			assert(fabsf(out.s - 1.0f) < 1e-3f && fabsf(out.b - 1.0f) < 1e-3f);
			assert(lv.red == 255 && lv.green == 0 && lv.blue == 0 && lv.white == 0);
			red_ticks++;
		}
		if (prev_blue >= 0 && prev_blue != expected_blue)
			transitions++;
		prev_blue = expected_blue;
	}
	assert(red_ticks == 120);
	assert(blue_ticks == 120);
	assert(transitions == 119);

	/* At exact expiry t0 + 60000 ms: resumes normal mode look and signals unlink */
	{
		uint64_t exp_ms = until_ms;
		double exp_s = (double)exp_ms / 1000.0;
		struct hsb base = led_engine_at(&eng, exp_s);
		struct hsb out;

		assert(led_identify_update(&id, buf, exp_ms, &unlink_flag) == 0);
		assert(id.active == 0 && unlink_flag == 1);
		assert(led_identify_remaining_s(&id, exp_ms) == 0);

		out = led_identify_over(base, &id, exp_ms);
		assert(fabsf(out.h - base.h) < 1e-4f);
		assert(fabsf(out.s - base.s) < 1e-4f);
		assert(fabsf(out.b - base.b) < 1e-4f);
		if (mode == LED_MODE_SDR)
			assert(fabsf(out.h - 120.0f) < 1e-3f);	/* green steady restored */
		else
			assert(fabsf(out.h - 180.0f) < 1e-3f);	/* cyan tactical searching restored */
	}
}

static void test_cancel_extend_and_paperclip_priority(void)
{
	struct led_engine eng;
	struct led_identify id;
	struct led_status st = { .link = 1, .loaded = 1 };
	struct led_look ready = led_look_for(&st);
	struct led_key key;
	int unlink_flag = 0;
	char buf[32];

	memset(&id, 0, sizeof(id));
	led_engine_start(&eng, 0.0);
	led_engine_show(&eng, &ready, 10.0);

	/* Start 60 s identify at t = 20.0 s */
	snprintf(buf, sizeof(buf), "%llu\n", 80000ULL);
	assert(led_identify_update(&id, buf, 20000ULL, &unlink_flag) == 1);
	assert(led_identify_remaining_s(&id, 20000ULL) == 60);

	/* Paperclip key press (LED_KEY_ON: green) strictly overrides identify on both RED and BLUE ticks */
	led_key_parse("on 20.0", &key);
	for (uint64_t dt = 0; dt <= 750; dt += 250) {
		uint64_t now_ms = 20200ULL + dt;
		double now_s = (double)now_ms / 1000.0;
		struct hsb base = led_engine_at(&eng, now_s);
		struct hsb after_id = led_identify_over(base, &id, now_ms);
		struct hsb final_c = led_key_over(after_id, &key, now_s);

		/* Paperclip key owns 100% -> hue is LED_KEY_HUE_ON (120 = green), not 0 or 240 */
		assert(fabsf(final_c.h - LED_KEY_HUE_ON) < 1e-3f);
	}

	/* Extend while active keeps start_ms smooth and updates remaining_s */
	snprintf(buf, sizeof(buf), "%llu\n", 100000ULL);
	assert(led_identify_update(&id, buf, 25000ULL, &unlink_flag) == 1);
	assert(id.start_ms == 20000ULL);
	assert(led_identify_remaining_s(&id, 25000ULL) == 75);

	/* Early cancel (file unlinked -> text == NULL) immediately restores green ready look */
	assert(led_identify_update(&id, NULL, 26000ULL, &unlink_flag) == 0);
	assert(id.active == 0 && unlink_flag == 0);
	{
		struct hsb base = led_engine_at(&eng, 26.0);
		struct hsb out = led_identify_over(base, &id, 26000ULL);

		assert(fabsf(out.h - 120.0f) < 1e-3f);
	}
}

int main(void)
{
	test_parse_and_malformed();
	verify_60s_blink_over_mode(LED_MODE_SDR);
	verify_60s_blink_over_mode(LED_MODE_TACTICAL);
	test_cancel_extend_and_paperclip_priority();
	printf("led_identify_check: ALL TESTS PASSED\n");
	return 0;
}
