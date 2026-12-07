// SPDX-License-Identifier: MIT
/*
 * ASAN+UBSAN C unit tests for T2-15:
 *   - kernel/w1700k_sdr/ledd.h tactical mode parsing, hint TTL expiry, and priority arbitration
 *   - services/sigwatch/src/webhook.c strict URL validation, SSRF/CRLF rejection, sanitization,
 *     per-category rate-limit cooldown, and bounded non-blocking queue.
 */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "ledd.h"
#include "sigwatch.h"

static void test_led_mode_parsing(void)
{
	enum led_mode m = LED_MODE_SDR;

	assert(led_mode_parse("LED_MODE=tactical\n", &m) == 1 && m == LED_MODE_TACTICAL);
	assert(led_mode_parse("LED_MODE=\"sdr\"\n", &m) == 1 && m == LED_MODE_SDR);
	assert(led_mode_parse("# comment\n  LED_MODE = 'tactical'  \n", &m) == 1 && m == LED_MODE_TACTICAL);
	assert(led_mode_parse("sdr\n", &m) == 1 && m == LED_MODE_SDR);
	assert(led_mode_parse("tactical\n", &m) == 1 && m == LED_MODE_TACTICAL);

	/* Invalid / unknown lines leave mode unchanged and return 0 */
	m = LED_MODE_SDR;
	assert(led_mode_parse("LED_MODE=disco\n", &m) == 0 && m == LED_MODE_SDR);
	assert(led_mode_parse("OTHER_KEY=tactical\n", &m) == 0 && m == LED_MODE_SDR);
	assert(led_mode_parse("", &m) == 0 && m == LED_MODE_SDR);
}

static void test_led_tactical_hints_and_arbitration(void)
{
	struct led_tactical_hint h;
	struct led_tactical_hint list[5];
	struct led_look lk;

	/* Valid 4-field daemon hints */
	assert(led_tactical_hint_parse("fault 5 100.000 15.0\n", 105.0, 0.0, &h) == 1);
	assert(h.active == 1 && h.state == LED_TAC_FAULT && h.priority == 5);

	/* Expired 4-field hint (crashed daemon) -> rejected */
	assert(led_tactical_hint_parse("fault 5 100.000 10.0\n", 110.5, 0.0, &h) == 0);
	assert(h.active == 0);

	/* Future timestamp bogus hint -> rejected */
	assert(led_tactical_hint_parse("alert 4 200.000 10.0\n", 100.0, 0.0, &h) == 0);

	/* Zero / negative TTL -> rejected */
	assert(led_tactical_hint_parse("alert 4 100.000 0.0\n", 100.0, 0.0, &h) == 0);
	assert(led_tactical_hint_parse("alert 4 100.000 -5.0\n", 100.0, 0.0, &h) == 0);

	/* Clear / none -> inactive */
	assert(led_tactical_hint_parse("clear 4 100.000 10.0\n", 100.0, 0.0, &h) == 0);
	assert(led_tactical_hint_parse("none\n", 100.0, 0.0, &h) == 0);

	/* 2-field and 1-field file-age fallback */
	assert(led_tactical_hint_parse("caution 12.0\n", 100.0, 5.0, &h) == 1);
	assert(h.state == LED_TAC_CAUTION && h.priority == 3);
	assert(led_tactical_hint_parse("caution 12.0\n", 100.0, 13.0, &h) == 0);
	assert(led_tactical_hint_parse("ok_gps\n", 100.0, 2.0, &h) == 1);
	assert(h.state == LED_TAC_OK_GPS && h.priority == 2);
	assert(led_tactical_hint_parse("ok_gps\n", 100.0, 20.0, &h) == 0);

	/* Priority arbitration: fault(5) > alert(4) > caution(3) > ok_gps(2) > searching(1) */
	assert(led_tactical_arbitrate(NULL, 0) == LED_TAC_SEARCHING);

	assert(led_tactical_hint_parse("searching 1 100.0 10.0", 101.0, 0, &list[0]) == 1);
	assert(led_tactical_arbitrate(list, 1) == LED_TAC_SEARCHING);

	assert(led_tactical_hint_parse("ok_gps 2 100.0 10.0", 101.0, 0, &list[1]) == 1);
	assert(led_tactical_arbitrate(list, 2) == LED_TAC_OK_GPS);

	assert(led_tactical_hint_parse("caution 3 100.0 10.0", 101.0, 0, &list[2]) == 1);
	assert(led_tactical_arbitrate(list, 3) == LED_TAC_CAUTION);

	assert(led_tactical_hint_parse("alert 4 100.0 10.0", 101.0, 0, &list[3]) == 1);
	assert(led_tactical_arbitrate(list, 4) == LED_TAC_ALERT);

	assert(led_tactical_hint_parse("fault 5 100.0 10.0", 101.0, 0, &list[4]) == 1);
	assert(led_tactical_arbitrate(list, 5) == LED_TAC_FAULT);

	/* Verify distinct visual looks */
	lk = led_look_for_tactical(LED_TAC_FAULT);
	assert(lk.pattern == LED_BLINK && lk.colour.h == 0.0f && fabsf(lk.period - 0.25f) < 1e-4f);
	lk = led_look_for_tactical(LED_TAC_ALERT);
	assert(lk.pattern == LED_BLINK && lk.colour.h == 0.0f && fabsf(lk.period - 0.60f) < 1e-4f);
	lk = led_look_for_tactical(LED_TAC_CAUTION);
	assert(lk.pattern == LED_BREATHE && lk.colour.h == 35.0f);
	lk = led_look_for_tactical(LED_TAC_OK_GPS);
	assert(lk.pattern == LED_BREATHE && lk.colour.h == 120.0f);
	lk = led_look_for_tactical(LED_TAC_SEARCHING);
	assert(lk.pattern == LED_BREATHE && lk.colour.h == 180.0f);
}

static void test_webhook_url_validation_and_queue(void)
{
	struct sw_webhook_url u;
	char err[128];

	/* Empty string -> cleanly disabled */
	assert(sw_webhook_parse_url("", &u, err, sizeof(err)) == 0);
	assert(u.enabled == 0 && u.target[0] == '\0');

	/* Valid local/LAN URLs + strict target sanitization (no query/token leak) */
	assert(sw_webhook_parse_url("http://127.0.0.1:8088/api/cot?token=SECRET123", &u, err, sizeof(err)) == 0);
	assert(u.enabled == 1);
	assert(strcmp(u.host, "127.0.0.1") == 0);
	assert(u.port == 8088);
	assert(strcmp(u.path, "/api/cot?token=SECRET123") == 0);
	assert(strcmp(u.target, "127.0.0.1:8088") == 0);
	assert(strstr(u.target, "SECRET123") == NULL);
	assert(strstr(u.target, "cot") == NULL);

	assert(sw_webhook_parse_url("http://10.77.0.10/hook", &u, err, sizeof(err)) == 0);
	assert(u.port == 80 && strcmp(u.target, "10.77.0.10:80") == 0 && strcmp(u.path, "/hook") == 0);

	assert(sw_webhook_parse_url("http://[::1]:9090/alert", &u, err, sizeof(err)) == 0);
	assert(u.is_ipv6 == 1 && u.port == 9090 && strcmp(u.target, "[::1]:9090") == 0);

	assert(sw_webhook_parse_url("http://siem.local:5000", &u, err, sizeof(err)) == 0);
	assert(strcmp(u.path, "/") == 0 && strcmp(u.target, "siem.local:5000") == 0);

	/* Rejections: scheme, CRLF, whitespace, userinfo, fragment, SSRF/link-local/metadata, obfuscated IP */
	static const char *const bad_urls[] = {
		"https://127.0.0.1:8443/hook",
		"file:///etc/passwd",
		"gopher://127.0.0.1:80/_test",
		"http://127.0.0.1:8080/a\r\nX-Inject: 1",
		"http://127.0.0.1:8080/a\nX-Inject: 1",
		"http://127.0.0.1:8080/a b",
		"http://user:pass@127.0.0.1:8080/hook",
		"http://127.0.0.1:8080/hook#frag",
		"http://169.254.169.254/latest/meta-data/",
		"http://169.254.0.1:80/x",
		"http://0.0.0.0:8080/x",
		"http://224.0.0.1:8080/x",
		"http://[fe80::1]:8080/x",
		"http://[::]:8080/x",
		"http://[::ffff:169.254.169.254]:80/x",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://2852039166/latest",
		"http://0xa9fea9fe/latest",
		"http://0251.254.169.254/latest",
		"http://127.0.0.1:0/hook",
		"http://127.0.0.1:65536/hook",
		"http://127.0.0.1:abc/hook",
		"http:///hook",
		"http://..bad../hook",
	};

	for (size_t i = 0; i < sizeof(bad_urls) / sizeof(bad_urls[0]); i++) {
		int rc = sw_webhook_parse_url(bad_urls[i], &u, err, sizeof(err));

		if (rc == 0) {
			fprintf(stderr, "FAIL: expected rejection for URL: %s\n", bad_urls[i]);
			assert(0);
		}
	}

	/* Per-category cooldown (>= 2 s) and bounded queue drop check (no worker thread needed) */
	struct sw_webhook wh;
	int en = 0;
	char target[160];
	uint64_t sent = 0, errs = 0, dropped = 0, rl = 0, cd = 0;

	sw_webhook_init(&wh, 500); /* clamped up to SW_WEBHOOK_COOLDOWN_MIN_MS (2000) */
	assert(sw_webhook_set_url(&wh, "http://127.0.0.1:19999/hook?k=secret", err, sizeof(err)) == 0);

	/* First ALPR accepted; second ALPR 500 ms later rate-limited; different category accepted */
	sw_webhook_enqueue(&wh, SW_CAT_ALPR, "ALERT", "ALPR Hit", 1, "sigwatch", 10000, 1700000000000ULL, 0);
	sw_webhook_enqueue(&wh, SW_CAT_ALPR, "ALERT", "ALPR Hit", 2, "sigwatch", 10500, 1700000000500ULL, 0);
	sw_webhook_enqueue(&wh, SW_CAT_DRONE_RID, "CAUTION", "DroneID", 3, "droneid", 10500, 1700000000500ULL, 0);
	/* ALPR again after >= 2000 ms accepted */
	sw_webhook_enqueue(&wh, SW_CAT_ALPR, "ALERT", "ALPR Hit", 4, "sigwatch", 12100, 1700000002100ULL, 0);

	sw_webhook_snapshot(&wh, &en, target, sizeof(target), &sent, &errs, &dropped, &rl, &cd);
	assert(en == 1);
	assert(strcmp(target, "127.0.0.1:19999") == 0);
	assert(cd == SW_WEBHOOK_COOLDOWN_MIN_MS);
	assert(rl == 1);
	assert(wh.q_count == 3);
	assert(dropped == 0);

	/* Overflow bounded queue cleanly without blocking */
	for (int k = 0; k < SW_WEBHOOK_QUEUE_SZ + 5; k++)
		sw_webhook_enqueue(&wh, SW_CAT_WATCHLIST, "ALERT", "Burst", (uint64_t)k, "sigwatch",
				   20000 + (uint64_t)k * 3000u, 1700000010000ULL, 0);
	sw_webhook_snapshot(&wh, &en, target, sizeof(target), &sent, &errs, &dropped, &rl, &cd);
	assert(wh.q_count == SW_WEBHOOK_QUEUE_SZ);
	assert(dropped == 8);

	sw_webhook_stop(&wh);
}

int main(void)
{
	test_led_mode_parsing();
	test_led_tactical_hints_and_arbitration();
	test_webhook_url_validation_and_queue();
	printf("tactical_led_webhook_check: ALL TESTS PASSED\n");
	return 0;
}
