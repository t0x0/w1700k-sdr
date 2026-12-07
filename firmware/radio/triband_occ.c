// SPDX-License-Identifier: MIT
/* Tri-band background spectrum occupancy across DSP0 (2.4 GHz), DSP1 (5 GHz), and DSP2 (6 GHz).
 *
 * Linked in WM CRAM and invoked from wm_main() (idle) and stream/producer.c (via function
 * pointers at MT7996_PROBE_TRIBAND_STEP_FN / MT7996_PROBE_TRIBAND_SETTLE_FN) so the 16 KiB
 * ULM1 stream producer stays compact and never stalls a 160/320 Msps stream.
 *
 * Safety invariants:
 *   - Never touches a DSP core's DTCM unless DSP_CORE_ENABLE has its bit set, DSP_CORE_RESET
 *     has its bit clear, and OCC_BOX_MAGIC/STATE confirm occ.c is running.
 *   - Never touches CAP_ROUTE_GRANT_A, GRANT_B[23:0], or GRANT_C (MCU hang hazard).
 *   - Never modifies ICAP0 or clears CAP_ROUTE_WPATH_POOL while streaming.
 *   - Yields MEM_DMA completely whenever host OCC_PERIOD != 0 or WM_WITH_TX TXBR is active.
 *   - Always settles any in-flight window capture and releases GRANT_B before host CTL or
 *     radio commands execute.
 */
#include <stdint.h>

#include "hw/mt7996/cap_route.h"
#include "hw/mt7996/dsp.h"
#include "hw/mt7996/icap.h"
#include "hw/mt7996/iq_format.h"
#include "hw/mt7996/mcu_dma.h"
#include "hw/mt7996/mcu_map.h"
#include "hw/mt7996/mcu_periph.h"
#include "hw/mt7996/phy.h"
#include "hw/mt7996/probe_page.h"
#include "../dsp/occ_layout.h"
#include "../wm/wm.h"
#include "radio.h"
#include "radio_cmd.h"
#include "triband_occ.h"

_Static_assert(MT7996_PROBE_TRIBAND_BASE >= MT7996_PROBE_WM_RES + MT7996_PROBE_RES_SIZE,
	       "triband_occ overlaps WM_RES");
_Static_assert(MT7996_PROBE_TRIBAND_BASE + 4u * MT7996_PROBE_TRIBAND_TOTAL_WORDS <=
	       MT7996_PROBE_TRIBAND_DMA_TX,
	       "triband_occ telemetry overlaps DMA descriptors");
_Static_assert(MT7996_PROBE_TRIBAND_DMA_RX - MT7996_PROBE_TRIBAND_DMA_TX >= 4u * MT7996_MCU_TXD_SIZE,
	       "triband_occ TX/RX DMA descriptor overlap");
_Static_assert(MT7996_PROBE_TRIBAND_DMA_RX + 4u * MT7996_MCU_TXD_SIZE <= MT7996_PROBE_TRIBAND_END,
	       "triband_occ DMA descriptors overflow TRIBAND_END");
_Static_assert(MT7996_PROBE_TRIBAND_END <= MT7996_PROBE_OWN_WM_STATUS,
	       "triband_occ overlaps OWN_WM_STATUS");

#define TB_R32(a)		(*(volatile uint32_t *)(uintptr_t)(a))
#define TB_CYCLES_PER_MS	(MT7996_MCU_CLOCK_HZ / 1000u)
#define TB_DEFAULT_PERIOD_MS	150u
#define TB_MIN_PERIOD_MS	50u
#define TB_MAX_PERIOD_MS	5000u
#define TB_IDLE_CTL_QUIET_MS	120u
#define TB_WIN_TIMEOUT_CYC	(2u * TB_CYCLES_PER_MS)		/* 2 ms */
#define TB_DMA_TIMEOUT_CYC	(5u * TB_CYCLES_PER_MS)		/* 5 ms */
#define TB_DSP_TIMEOUT_CYC	(50u * TB_CYCLES_PER_MS)	/* 50 ms */
#define TB_WIN_FAIL_BACKOFF_MS	2000u
#define TB_DMA_RING		4u
#define TB_DMA_BASE		MT7996_MEM_DMA_BASE
#define TB_TXD(i)		(MT7996_PROBE_TRIBAND_DMA_TX + (i) * MT7996_MCU_TXD_SIZE)
#define TB_RXD(i)		(MT7996_PROBE_TRIBAND_DMA_RX + (i) * MT7996_MCU_TXD_SIZE)
#define TB_POOL_CHUNK_MASK	((MT7996_IQ_POOL_MAX / MT7996_IQ_CHUNK_BYTES) - 1u)
#define TB_THR_DEFAULT_F32	0x40800000u			/* 4.0f IEEE-754 */
#define TB_EVERY_DEFAULT	64u

enum tb_phase {
	TB_PH_IDLE = 0,
	TB_PH_WIN_WAIT = 1,
	TB_PH_DMA_POOL = 2,
	TB_PH_DMA_WIN0 = 3,
	TB_PH_DMA_WIN1 = 4,
	TB_PH_DSP_WAIT = 5,
};

struct tb_band_state {
	uint32_t seq;
	uint32_t snapshots;
	uint32_t last_ok_ms;
	uint32_t last_try_ms;
	uint32_t backoff_until_ms;
	uint32_t dsp_req;
	uint32_t mirror_fast_seq;
	uint8_t valid;
	uint8_t dsp_reset_done;
	uint8_t last_timeout;
};

static struct tb_state {
	uint8_t phase;
	uint8_t cur_band;
	uint8_t cur_icap;
	uint8_t cur_src_code;
	uint8_t cur_streaming;
	uint8_t rr_next;
	uint8_t dma_active;
	uint32_t saved_cr8_0;
	uint32_t dma_cfg_saved;
	uint32_t step_from;
	uint32_t job_start_cyc;
	uint32_t poll_div;
	uint32_t last_cyc;
	uint32_t cyc_rem;
	uint32_t now_ms;
	uint32_t last_ctl_served;
	uint32_t last_ctl_ms;
	uint32_t updates;
	uint32_t errors;
	struct tb_band_state band[MT7996_PROBE_TRIBAND_BANDS];
} g_tb;

static inline uint32_t tb_rdcycle(void)
{
	uint32_t v;

	__asm__ volatile("csrr %0, mcycle" : "=r"(v));
	return v;
}

static inline void tb_fence(void)
{
	__asm__ volatile("fence" ::: "memory");
}

static uint32_t tb_hz_to_mhz(uint64_t hz)
{
	/* Avoid libgcc __udivdi3 on freestanding rv32: lo_hz <= 8 GHz (~8000 MHz). */
	uint64_t v = hz + 500000ull;
	uint32_t q = 0u;

	for (int bit = 13; bit >= 0; bit--) {
		uint64_t d = 1000000ull << (unsigned int)bit;

		if (v >= d) {
			v -= d;
			q |= 1u << (unsigned int)bit;
		}
	}
	return q;
}

static uint32_t tb_bw_to_mhz(uint32_t bw_class)
{
	static const uint16_t tbl[5] = { 20u, 40u, 80u, 160u, 320u };

	return bw_class < 5u ? tbl[bw_class] : 0u;
}

static void tb_tick_clock(void)
{
	uint32_t now = tb_rdcycle();
	uint32_t dc = now - g_tb.last_cyc;

	g_tb.last_cyc = now;
	g_tb.cyc_rem += dc;
	if (g_tb.cyc_rem >= TB_CYCLES_PER_MS) {
		uint32_t dm = g_tb.cyc_rem / TB_CYCLES_PER_MS;

		g_tb.now_ms += dm;
		g_tb.cyc_rem -= dm * TB_CYCLES_PER_MS;
	}
}

static int tb_dsp_ready(uint32_t core)
{
	uint32_t bit = MT7996_DSP_CORE_BIT(core);
	uint32_t dtcm;

	if (core >= MT7996_PROBE_TRIBAND_BANDS)
		return 0;
	if (!(TB_R32(MT7996_DSP_CORE_ENABLE) & bit) || (TB_R32(MT7996_DSP_CORE_RESET) & bit))
		return 0;
	dtcm = MT7996_DSP_MCU_DTCM(core);
	if (TB_R32(dtcm + OCC_BOX_MAGIC) != OCC_MAGIC)
		return 0;
	if (TB_R32(dtcm + OCC_BOX_STATE) != OCC_STATE_RUNNING)
		return 0;
	return 1;
}

static uint32_t tb_probe_dsp_mask(void)
{
	uint32_t mask = 0u;

	for (uint32_t c = 0u; c < MT7996_PROBE_TRIBAND_BANDS; c++)
		if (tb_dsp_ready(c))
			mask |= 1u << c;
	return mask;
}

static void tb_dma_stop(void)
{
	const uint32_t dis = MT7996_MCU_DMA_GLO_TX_DMA_EN | MT7996_MCU_DMA_GLO_RX_DMA_EN |
			     MT7996_MCU_DMA_GLO_TX_DMA_BUSY | MT7996_MCU_DMA_GLO_RX_DMA_BUSY;

	if (!g_tb.dma_active)
		return;
	/* Never turn off MEM_DMA TX/RX enables if host single-band occupancy owns the engine. */
	if (TB_R32(MT7996_PROBE_OCC_STATE) != MT7996_PROBE_OCC_ST_RUNNING)
		TB_R32(MT7996_MCU_DMA_GLO_CFG(TB_DMA_BASE)) = g_tb.dma_cfg_saved & ~dis;
	g_tb.dma_active = 0u;
}

static int tb_dma_kick(uint32_t src, uint32_t dst, uint32_t bytes)
{
	const uint32_t busy = MT7996_MCU_DMA_GLO_TX_DMA_BUSY | MT7996_MCU_DMA_GLO_RX_DMA_BUSY;
	uint32_t cfg = TB_R32(MT7996_MCU_DMA_GLO_CFG(TB_DMA_BASE));

	if ((cfg & busy) ||
	    TB_R32(MT7996_MCU_DMA_TX_CIDX(TB_DMA_BASE, 0)) !=
	    TB_R32(MT7996_MCU_DMA_TX_DIDX(TB_DMA_BASE, 0)))
		return -1;
	g_tb.dma_cfg_saved = cfg;
	TB_R32(MT7996_MCU_DMA_GLO_CFG(TB_DMA_BASE)) =
		cfg & ~(MT7996_MCU_DMA_GLO_TX_DMA_EN | MT7996_MCU_DMA_GLO_RX_DMA_EN | busy);

	for (uint32_t i = 0u; i < TB_DMA_RING; i++) {
		TB_R32(TB_TXD(i) + MT7996_MCU_TXD_W0_BUF0) = (i == 0u) ? src : 0u;
		TB_R32(TB_TXD(i) + MT7996_MCU_TXD_W1_CTRL) =
			(i == 0u) ? (MT7996_MCU_TXD_LS0 | HW_PREP(MT7996_MCU_TXD_SDL0, bytes))
				  : MT7996_MCU_TXD_DDONE;
		TB_R32(TB_TXD(i) + MT7996_MCU_TXD_W2_BUF1) = 0u;
		TB_R32(TB_TXD(i) + MT7996_MCU_TXD_W3_INFO) = 0u;
		TB_R32(TB_RXD(i) + MT7996_MCU_TXD_W0_BUF0) = dst;
		TB_R32(TB_RXD(i) + MT7996_MCU_TXD_W1_CTRL) = HW_PREP(MT7996_MCU_TXD_SDL0, bytes);
		TB_R32(TB_RXD(i) + MT7996_MCU_TXD_W2_BUF1) = 0u;
		TB_R32(TB_RXD(i) + MT7996_MCU_TXD_W3_INFO) = 0u;
	}
	tb_fence();
	TB_R32(MT7996_MCU_DMA_TX_BASE(TB_DMA_BASE, 0)) = MT7996_PROBE_TRIBAND_DMA_TX;
	TB_R32(MT7996_MCU_DMA_TX_CNT(TB_DMA_BASE, 0)) = TB_DMA_RING;
	TB_R32(MT7996_MCU_DMA_TX_CIDX(TB_DMA_BASE, 0)) = 0u;
	TB_R32(MT7996_MCU_DMA_RX_BASE(TB_DMA_BASE, 0)) = MT7996_PROBE_TRIBAND_DMA_RX;
	TB_R32(MT7996_MCU_DMA_RX_CNT(TB_DMA_BASE, 0)) = TB_DMA_RING;
	TB_R32(MT7996_MCU_DMA_RX_CIDX(TB_DMA_BASE, 0)) = 0u;
	TB_R32(MT7996_MCU_DMA_RST_DTX_PTR(TB_DMA_BASE)) = 1u;
	TB_R32(MT7996_MCU_DMA_RST_DRX_PTR(TB_DMA_BASE)) = 1u;
	TB_R32(MT7996_MCU_DMA_RX_CIDX(TB_DMA_BASE, 0)) = TB_DMA_RING - 1u;
	TB_R32(MT7996_MCU_DMA_GLO_CFG(TB_DMA_BASE)) =
		(cfg & ~busy) | MT7996_MCU_DMA_GLO_TX_DMA_EN | MT7996_MCU_DMA_GLO_RX_DMA_EN;
	tb_fence();
	TB_R32(MT7996_MCU_DMA_TX_CIDX(TB_DMA_BASE, 0)) = 1u;
	g_tb.dma_active = 1u;
	g_tb.step_from = tb_rdcycle();
	return 0;
}

/* Returns 1 = done ok, 0 = still busy, -1 = error/timeout. */
static int tb_dma_poll(uint32_t expect_bytes)
{
	uint32_t v = TB_R32(TB_RXD(0) + MT7996_MCU_TXD_W1_CTRL);

	if (TB_R32(MT7996_MCU_DMA_TX_DIDX(TB_DMA_BASE, 0)) != 1u ||
	    TB_R32(MT7996_MCU_DMA_RX_DIDX(TB_DMA_BASE, 0)) != 1u ||
	    !(v & MT7996_MCU_TXD_DDONE)) {
		if (tb_rdcycle() - g_tb.step_from > TB_DMA_TIMEOUT_CYC) {
			tb_dma_stop();
			return -1;
		}
		return 0;
	}
	tb_dma_stop();
	return HW_GET(MT7996_MCU_TXD_SDL0, v) == expect_bytes ? 1 : -1;
}

static void tb_win_release(uint32_t inst, int streaming)
{
	TB_R32(MT7996_ICAP_CR0(inst)) = MT7996_ICAP_CR0_IDLE;
	TB_R32(MT7996_CAP_ROUTE_GRANT_B) = 0u;
	if (streaming) {
		TB_R32(MT7996_CAP_ROUTE_OWNER) = MT7996_CAP_ROUTE_OWNER_TYPE0;
		TB_R32(MT7996_CAP_ROUTE_WPATH) = MT7996_CAP_ROUTE_WPATH_TYPE0;
		TB_R32(MT7996_CAP_ROUTE_WPATH2) = MT7996_CAP_ROUTE_WPATH2_TYPE0;
		TB_R32(MT7996_CAP_ROUTE_WINDOW) = MT7996_CAP_ROUTE_WINDOW_UPPER;
	} else {
		TB_R32(MT7996_CAP_ROUTE_OWNER) = 0u;
		TB_R32(MT7996_CAP_ROUTE_WPATH) = 0u;
		TB_R32(MT7996_CAP_ROUTE_WPATH2) = 0u;
		TB_R32(MT7996_CAP_ROUTE_WINDOW) = MT7996_CAP_ROUTE_WINDOW_UPPER;
		if (inst == 0u)
			TB_R32(MT7996_ICAP_CR8(0)) = g_tb.saved_cr8_0;
	}
	tb_fence();
}

static void tb_win_start(uint32_t band, uint32_t inst, int streaming)
{
	uint32_t cr8 = (band >= MT7996_PHY_BAND_6G ? MT7996_ICAP_CR8_AFE_SEL : 0u) |
		       (band & MT7996_ICAP_CR8_WF_BANK_SEL);

	if (!streaming && inst == 0u)
		g_tb.saved_cr8_0 = TB_R32(MT7996_ICAP_CR8(0));
	TB_R32(MT7996_ICAP_CR0(inst)) = MT7996_ICAP_CR0_HELD;
	TB_R32(MT7996_ICAP_CR0(inst)) = MT7996_ICAP_CR0_IDLE;
	TB_R32(MT7996_ICAP_CR8(inst)) = cr8;
	TB_R32(MT7996_ICAP_CR2(inst)) = MT7996_ICAP_WINDOW_START;
	TB_R32(MT7996_ICAP_CR3(inst)) = MT7996_ICAP_WINDOW_END;
	TB_R32(MT7996_ICAP_CR5(inst)) = MT7996_IQ_WIN_BEATS;
	TB_R32(MT7996_ICAP_CR10(inst)) = 0u;

	if (streaming) {
		uint32_t owner = (MT7996_CAP_ROUTE_OWNER_TYPE0 & ~MT7996_CAP_ROUTE_OWNER_WINDOW) |
				 HW_PREP(MT7996_CAP_ROUTE_OWNER_WINDOW, inst);
		uint32_t wpath = MT7996_CAP_ROUTE_WPATH_TYPE0 |
				 (inst == 1u ? MT7996_CAP_ROUTE_WPATH_ICAP1 : 0u);
		uint32_t wpath2 = MT7996_CAP_ROUTE_WPATH2_TYPE0 |
				  (inst == 2u ? MT7996_CAP_ROUTE_WPATH2_ICAP2 : 0u);

		TB_R32(MT7996_CAP_ROUTE_OWNER) = owner;
		TB_R32(MT7996_CAP_ROUTE_WINDOW) = MT7996_CAP_ROUTE_WINDOW_UPPER;
		TB_R32(MT7996_CAP_ROUTE_WPATH) = wpath;
		TB_R32(MT7996_CAP_ROUTE_WPATH2) = wpath2;
		TB_R32(MT7996_CAP_ROUTE_GRANT_B) = MT7996_CAP_ROUTE_GRANT_B_ALL;
	} else {
		TB_R32(MT7996_CAP_ROUTE_OWNER) = HW_PREP(MT7996_CAP_ROUTE_OWNER_WINDOW, inst);
		TB_R32(MT7996_CAP_ROUTE_WINDOW) = MT7996_CAP_ROUTE_WINDOW_UPPER;
		TB_R32(MT7996_CAP_ROUTE_WPATH) =
			(inst == 0u) ? MT7996_CAP_ROUTE_WPATH_ICAP0 :
			(inst == 1u) ? MT7996_CAP_ROUTE_WPATH_ICAP1 : 0u;
		TB_R32(MT7996_CAP_ROUTE_WPATH2) = (inst == 2u) ? MT7996_CAP_ROUTE_WPATH2_ICAP2 : 0u;
		TB_R32(MT7996_CAP_ROUTE_GRANT_B) = MT7996_CAP_ROUTE_GRANT_B_ALL;
	}
	tb_fence();
	TB_R32(MT7996_ICAP_CR0(inst)) = MT7996_ICAP_CR0_ARM;
	TB_R32(MT7996_ICAP_CR0(inst)) = MT7996_ICAP_CR0_TRIGGER;
	g_tb.step_from = tb_rdcycle();
}

static int tb_kick_dsp(uint32_t band)
{
	uint32_t dtcm = MT7996_DSP_MCU_DTCM(band);
	struct tb_band_state *bs = &g_tb.band[band];
	uint32_t cur_req = TB_R32(dtcm + OCC_REQ);

	if (TB_R32(dtcm + OCC_DONE) != cur_req)
		return -1;
	bs->dsp_req = cur_req + 1u;
	TB_R32(dtcm + OCC_FLAGS) = bs->dsp_reset_done ? 0u : OCC_FLAG_RESET;
	TB_R32(dtcm + OCC_THRESHOLD) = TB_THR_DEFAULT_F32;
	TB_R32(dtcm + OCC_EVERY) = TB_EVERY_DEFAULT;
	tb_fence();
	TB_R32(dtcm + OCC_REQ) = bs->dsp_req;
	bs->dsp_reset_done = 1u;
	g_tb.step_from = tb_rdcycle();
	return 0;
}

static void tb_publish_band(uint32_t band, uint32_t core, uint32_t src_code, int is_stream, int is_win)
{
	uint32_t dtcm = MT7996_DSP_MCU_DTCM(core);
	uint32_t fast = dtcm + OCC_FAST_SUMMARY;
	uint32_t base = MT7996_PROBE_TRIBAND_BAND_BASE(band);
	struct tb_band_state *bs = &g_tb.band[band];
	uint32_t f_magic = TB_R32(fast + 0x00u);
	uint32_t f_flags, f_levels, f_occ, flags;

	if (f_magic != OCC_FAST_MAGIC) {
		g_tb.errors++;
		TB_R32(MT7996_PROBE_TRIBAND_ERRORS) = g_tb.errors;
		return;
	}
	f_flags = TB_R32(fast + 0x08u);
	f_levels = TB_R32(fast + 0x0cu);
	f_occ = TB_R32(fast + 0x10u);

	flags = MT7996_PROBE_TRIBAND_BF_VALID | MT7996_PROBE_TRIBAND_BF_ACTIVE |
		HW_PREP(MT7996_PROBE_TRIBAND_BF_DSP_CORE, core) |
		HW_PREP(MT7996_PROBE_TRIBAND_BF_ICAP_SRC, src_code);
	if (is_stream)
		flags |= MT7996_PROBE_TRIBAND_BF_STREAMING;
	if (is_win)
		flags |= MT7996_PROBE_TRIBAND_BF_WINDOW;
	if (f_flags & OCC_FAST_FLAG_LEARNED)
		flags |= MT7996_PROBE_TRIBAND_BF_LEARNED;

	bs->snapshots++;
	bs->valid = 1u;
	bs->last_timeout = 0u;
	bs->last_ok_ms = g_tb.now_ms;

	/* Lock-free seqlock: odd during write, even once complete. */
	bs->seq += 1u;
	TB_R32(base + MT7996_PROBE_TRIBAND_B_SEQ) = bs->seq;
	tb_fence();

	TB_R32(base + MT7996_PROBE_TRIBAND_B_FLAGS) = flags;
	TB_R32(base + MT7996_PROBE_TRIBAND_B_LO_MHZ) =
		radio_band[band].set ? tb_hz_to_mhz(radio_band[band].lo_hz) : 0u;
	TB_R32(base + MT7996_PROBE_TRIBAND_B_BW_MHZ) =
		radio_band[band].set ? tb_bw_to_mhz(radio_band[band].bw) : 0u;
	TB_R32(base + MT7996_PROBE_TRIBAND_B_LEVELS) = f_levels;
	TB_R32(base + MT7996_PROBE_TRIBAND_B_OCC) = f_occ;
	TB_R32(base + MT7996_PROBE_TRIBAND_B_SNAPSHOTS) = bs->snapshots;
	TB_R32(base + MT7996_PROBE_TRIBAND_B_TICKS_MS) = g_tb.now_ms;
	for (uint32_t w = 0u; w < MT7996_PROBE_TRIBAND_BIN_WORDS; w++)
		TB_R32(base + MT7996_PROBE_TRIBAND_B_BINS + 4u * w) = TB_R32(fast + 0x14u + 4u * w);

	tb_fence();
	bs->seq += 1u;
	TB_R32(base + MT7996_PROBE_TRIBAND_B_SEQ) = bs->seq;

	g_tb.updates++;
	TB_R32(MT7996_PROBE_TRIBAND_UPDATES) = g_tb.updates;
	TB_R32(MT7996_PROBE_TRIBAND_CYCLES) = tb_rdcycle() - g_tb.job_start_cyc;
}

static void tb_mark_band_stale_flags(uint32_t rstate, uint32_t period_ms, uint32_t active_band, int streaming)
{
	uint32_t stale_ms = period_ms * 6u;

	if (stale_ms < 1500u)
		stale_ms = 1500u;
	for (uint32_t b = 0u; b < MT7996_PROBE_TRIBAND_BANDS; b++) {
		uint32_t base = MT7996_PROBE_TRIBAND_BAND_BASE(b);
		struct tb_band_state *bs = &g_tb.band[b];
		uint32_t flags = TB_R32(base + MT7996_PROBE_TRIBAND_B_FLAGS);
		uint32_t nf = flags;

		if ((rstate & RADIO_STATE_CAPTURE(b)) && radio_band[b].set)
			nf |= MT7996_PROBE_TRIBAND_BF_ACTIVE;
		else
			nf &= ~MT7996_PROBE_TRIBAND_BF_ACTIVE;
		if (streaming && b == active_band)
			nf |= MT7996_PROBE_TRIBAND_BF_STREAMING;
		else
			nf &= ~MT7996_PROBE_TRIBAND_BF_STREAMING;
		if (bs->valid && (uint32_t)(g_tb.now_ms - bs->last_ok_ms) > stale_ms)
			nf |= MT7996_PROBE_TRIBAND_BF_STALE;
		if (bs->last_timeout)
			nf |= MT7996_PROBE_TRIBAND_BF_TIMEOUT;
		if (nf != flags)
			TB_R32(base + MT7996_PROBE_TRIBAND_B_FLAGS) = nf;
	}
}

static uint32_t tb_active_band(uint32_t rstate, int streaming)
{
	if (streaming) {
		uint32_t b = HW_GET(MT7996_ICAP_CR8_BAND, TB_R32(MT7996_ICAP_CR8(0)));

		if (b < MT7996_PROBE_TRIBAND_BANDS)
			return b;
	}
	for (uint32_t b = 0u; b < MT7996_PROBE_TRIBAND_BANDS; b++)
		if (rstate & RADIO_STATE_SELECTED(b))
			return b;
	return 0xffffffffu;
}

void triband_occ_init(void)
{
	uint8_t *p = (uint8_t *)&g_tb;

	for (uint32_t i = 0u; i < sizeof(g_tb); i++)
		p[i] = 0u;
	g_tb.last_cyc = tb_rdcycle();
	g_tb.last_ctl_served = TB_R32(MT7996_PROBE_CTL_SERVED);

	for (uint32_t i = 0u; i < MT7996_PROBE_TRIBAND_TOTAL_WORDS; i++)
		TB_R32(MT7996_PROBE_TRIBAND_BASE + 4u * i) = 0u;

	TB_R32(MT7996_PROBE_TRIBAND_VERSION) = MT7996_PROBE_TRIBAND_VER_VAL;
	TB_R32(MT7996_PROBE_TRIBAND_ENABLE) = MT7996_PROBE_TRIBAND_EN_ON;
	TB_R32(MT7996_PROBE_TRIBAND_STATE) = MT7996_PROBE_TRIBAND_ST_PAUSED;
	TB_R32(MT7996_PROBE_TRIBAND_ACTIVE_BAND) = 0xffffffffu;
	TB_R32(MT7996_PROBE_TRIBAND_PERIOD_MS) = TB_DEFAULT_PERIOD_MS;
	TB_R32(MT7996_PROBE_TRIBAND_STEP_FN) = (uint32_t)(uintptr_t)triband_occ_step;
	TB_R32(MT7996_PROBE_TRIBAND_SETTLE_FN) = (uint32_t)(uintptr_t)triband_occ_settle;
	tb_fence();
	TB_R32(MT7996_PROBE_TRIBAND_MAGIC) = MT7996_PROBE_TRIBAND_MAGIC_VAL;
}

void triband_occ_settle(void)
{
	if (g_tb.phase == TB_PH_WIN_WAIT)
		tb_win_release(g_tb.cur_icap, g_tb.cur_streaming);
	if (g_tb.dma_active) {
		uint32_t t0 = tb_rdcycle();

		while ((TB_R32(MT7996_MCU_DMA_GLO_CFG(TB_DMA_BASE)) &
			(MT7996_MCU_DMA_GLO_TX_DMA_BUSY | MT7996_MCU_DMA_GLO_RX_DMA_BUSY)) &&
		       (tb_rdcycle() - t0 < TB_WIN_TIMEOUT_CYC))
			;
		tb_dma_stop();
	}
	g_tb.phase = TB_PH_IDLE;
}

static uint32_t tb_period_ms(void)
{
	uint32_t p = TB_R32(MT7996_PROBE_TRIBAND_PERIOD_MS);

	if (p < TB_MIN_PERIOD_MS)
		return TB_MIN_PERIOD_MS;
	if (p > TB_MAX_PERIOD_MS)
		return TB_MAX_PERIOD_MS;
	return p;
}

void triband_occ_step(int ctl_busy, uint32_t stream_chunk, int streaming)
{
	uint32_t en, rstate, active_band, period_ms, dsp_mask;
	int host_occ_on;

	/* Fast throttle while idle so producer's hot loop spends almost zero cycles here. */
	if (g_tb.phase == TB_PH_IDLE && ((++g_tb.poll_div) & 63u))
		return;

	tb_tick_clock();

	/* Track host CTL activity when not streaming so w1700k-specd has exclusive ICAP0 access. */
	{
		uint32_t served = TB_R32(MT7996_PROBE_CTL_SERVED);

		if (served != g_tb.last_ctl_served || ctl_busy) {
			g_tb.last_ctl_served = served;
			g_tb.last_ctl_ms = g_tb.now_ms;
		}
	}

	en = TB_R32(MT7996_PROBE_TRIBAND_ENABLE);
	if (!(en & MT7996_PROBE_TRIBAND_EN_ON) || (en & MT7996_PROBE_TRIBAND_EN_PAUSE)) {
		if (g_tb.phase != TB_PH_IDLE)
			triband_occ_settle();
		TB_R32(MT7996_PROBE_TRIBAND_STATE) =
			(en & MT7996_PROBE_TRIBAND_EN_PAUSE) ? MT7996_PROBE_TRIBAND_ST_PAUSED
							     : MT7996_PROBE_TRIBAND_ST_OFF;
		return;
	}

	/* Yield to TX bridge (if compiled in and active) or active host CTL program. */
	if (ctl_busy ||
	    (TB_R32(MT7996_PROBE_TXBR_MAGIC) == MT7996_PROBE_TXBR_MAGIC_VAL &&
	     TB_R32(MT7996_PROBE_TXBR_CTRL) != MT7996_PROBE_TXBR_CTRL_IDLE)) {
		if (g_tb.phase != TB_PH_IDLE && g_tb.phase != TB_PH_DSP_WAIT)
			triband_occ_settle();
		return;
	}

	rstate = TB_R32(WM_STATUS + WM_RADIO_STATE);
	if (!(rstate & RADIO_STATE_UP)) {
		if (g_tb.phase != TB_PH_IDLE)
			triband_occ_settle();
		TB_R32(MT7996_PROBE_TRIBAND_STATE) = MT7996_PROBE_TRIBAND_ST_PAUSED;
		TB_R32(MT7996_PROBE_TRIBAND_ACTIVE_BAND) = 0xffffffffu;
		return;
	}

	active_band = tb_active_band(rstate, streaming);
	TB_R32(MT7996_PROBE_TRIBAND_ACTIVE_BAND) = active_band;
	period_ms = tb_period_ms();

	/* Yield MEM_DMA to host single-band occupancy (stream/occ.h) if active; passively mirror DSP0. */
	host_occ_on = (TB_R32(MT7996_PROBE_OCC_PERIOD) != 0u) ||
		      (TB_R32(MT7996_PROBE_OCC_STATE) == MT7996_PROBE_OCC_ST_RUNNING);
	if (host_occ_on) {
		if (g_tb.phase != TB_PH_IDLE)
			triband_occ_settle();
		if (active_band < MT7996_PROBE_TRIBAND_BANDS && tb_dsp_ready(0u)) {
			uint32_t fseq = TB_R32(MT7996_DSP_MCU_DTCM(0u) + OCC_FAST_SUMMARY + 0x04u);

			if (fseq != g_tb.band[active_band].mirror_fast_seq) {
				g_tb.band[active_band].mirror_fast_seq = fseq;
				g_tb.job_start_cyc = tb_rdcycle();
				tb_publish_band(active_band, 0u, 0u, streaming, 0);
			}
		}
		tb_mark_band_stale_flags(rstate, period_ms, active_band, streaming);
		TB_R32(MT7996_PROBE_TRIBAND_STATE) = MT7996_PROBE_TRIBAND_ST_RUNNING;
		return;
	}

	/* Advance active phase if in progress. */
	switch (g_tb.phase) {
	case TB_PH_WIN_WAIT: {
		uint32_t cr0 = TB_R32(MT7996_ICAP_CR0(g_tb.cur_icap));

		if (cr0 & MT7996_ICAP_CR0_CAPTURE) {
			if (tb_rdcycle() - g_tb.step_from > TB_WIN_TIMEOUT_CYC) {
				tb_win_release(g_tb.cur_icap, g_tb.cur_streaming);
				g_tb.band[g_tb.cur_band].last_timeout = 1u;
				g_tb.band[g_tb.cur_band].backoff_until_ms = g_tb.now_ms + TB_WIN_FAIL_BACKOFF_MS;
				g_tb.errors++;
				TB_R32(MT7996_PROBE_TRIBAND_ERRORS) = g_tb.errors;
				g_tb.phase = TB_PH_IDLE;
			}
			return;
		}
		tb_win_release(g_tb.cur_icap, g_tb.cur_streaming);
		if (tb_dma_kick(MT7996_IQ_WIN_BASE,
				MT7996_DSP_MCU_DTCM(g_tb.cur_band) + OCC_SAMPLE_AT, 4096u) < 0) {
			g_tb.errors++;
			TB_R32(MT7996_PROBE_TRIBAND_ERRORS) = g_tb.errors;
			g_tb.phase = TB_PH_IDLE;
			return;
		}
		g_tb.phase = TB_PH_DMA_WIN0;
		return;
	}
	case TB_PH_DMA_WIN0: {
		int rc = tb_dma_poll(4096u);

		if (rc == 0)
			return;
		if (rc < 0 ||
		    tb_dma_kick(MT7996_IQ_WIN_BASE + 0x2000u,
				MT7996_DSP_MCU_DTCM(g_tb.cur_band) + OCC_SAMPLE_AT + 0x1000u, 4096u) < 0) {
			g_tb.errors++;
			TB_R32(MT7996_PROBE_TRIBAND_ERRORS) = g_tb.errors;
			g_tb.phase = TB_PH_IDLE;
			return;
		}
		g_tb.phase = TB_PH_DMA_WIN1;
		return;
	}
	case TB_PH_DMA_WIN1:
	case TB_PH_DMA_POOL: {
		uint32_t expect = (g_tb.phase == TB_PH_DMA_POOL) ? MT7996_IQ_CHUNK_BYTES : 4096u;
		int rc = tb_dma_poll(expect);

		if (rc == 0)
			return;
		if (rc < 0) {
			g_tb.errors++;
			TB_R32(MT7996_PROBE_TRIBAND_ERRORS) = g_tb.errors;
			g_tb.phase = TB_PH_IDLE;
			return;
		}
		if (tb_kick_dsp(g_tb.cur_band) < 0) {
			g_tb.errors++;
			TB_R32(MT7996_PROBE_TRIBAND_ERRORS) = g_tb.errors;
			g_tb.phase = TB_PH_IDLE;
			return;
		}
		g_tb.phase = TB_PH_DSP_WAIT;
		return;
	}
	case TB_PH_DSP_WAIT: {
		uint32_t b = g_tb.cur_band;
		uint32_t dtcm = MT7996_DSP_MCU_DTCM(b);

		if (TB_R32(dtcm + OCC_DONE) != g_tb.band[b].dsp_req) {
			if (tb_rdcycle() - g_tb.step_from > TB_DSP_TIMEOUT_CYC) {
				g_tb.errors++;
				TB_R32(MT7996_PROBE_TRIBAND_ERRORS) = g_tb.errors;
				g_tb.phase = TB_PH_IDLE;
			}
			return;
		}
		tb_publish_band(b, b, g_tb.cur_src_code,
				g_tb.cur_streaming && b == active_band,
				g_tb.cur_src_code != 0u);
		g_tb.phase = TB_PH_IDLE;
		return;
	}
	default:
		break;
	}

	/* TB_PH_IDLE: check DSP availability, update stale flags, and schedule next due band. */
	dsp_mask = tb_probe_dsp_mask();
	TB_R32(MT7996_PROBE_TRIBAND_DSP_MASK) = dsp_mask;
	tb_mark_band_stale_flags(rstate, period_ms, active_band, streaming);
	if (!dsp_mask) {
		TB_R32(MT7996_PROBE_TRIBAND_STATE) = MT7996_PROBE_TRIBAND_ST_NO_DSP;
		return;
	}
	TB_R32(MT7996_PROBE_TRIBAND_STATE) = MT7996_PROBE_TRIBAND_ST_RUNNING;

	/* When idle (no stream), wait for CTL quiet period so w1700k-specd owns ICAP0 undisturbed. */
	if (!streaming && (uint32_t)(g_tb.now_ms - g_tb.last_ctl_ms) < TB_IDLE_CTL_QUIET_MS)
		return;

	for (uint32_t i = 0u; i < MT7996_PROBE_TRIBAND_BANDS; i++) {
		uint32_t b = (g_tb.rr_next + i) % MT7996_PROBE_TRIBAND_BANDS;
		struct tb_band_state *bs = &g_tb.band[b];

		if (!(dsp_mask & (1u << b)))
			continue;
		if (!(rstate & RADIO_STATE_CAPTURE(b)) || !radio_band[b].set)
			continue;
		if (bs->last_try_ms && (uint32_t)(g_tb.now_ms - bs->last_try_ms) < period_ms)
			continue;
		if (bs->backoff_until_ms && (int32_t)(g_tb.now_ms - bs->backoff_until_ms) < 0)
			continue;
		/* Ensure the target DSP core is idle before starting a copy into its sample buffer. */
		if (TB_R32(MT7996_DSP_MCU_DTCM(b) + OCC_DONE) != TB_R32(MT7996_DSP_MCU_DTCM(b) + OCC_REQ))
			continue;

		g_tb.rr_next = (uint8_t)((b + 1u) % MT7996_PROBE_TRIBAND_BANDS);
		bs->last_try_ms = g_tb.now_ms ? g_tb.now_ms : 1u;
		g_tb.cur_band = (uint8_t)b;
		g_tb.cur_streaming = (uint8_t)(streaming ? 1u : 0u);
		g_tb.job_start_cyc = tb_rdcycle();

		if (streaming && b == active_band) {
			uint32_t pool_src;

			if (!stream_chunk)
				return;
			pool_src = MT7996_IQ_POOL_BASE +
				   (((stream_chunk - 1u) & TB_POOL_CHUNK_MASK) * MT7996_IQ_CHUNK_BYTES);
			g_tb.cur_icap = 0u;
			g_tb.cur_src_code = 0u;
			if (tb_dma_kick(pool_src, MT7996_DSP_MCU_DTCM(b) + OCC_SAMPLE_AT,
					MT7996_IQ_CHUNK_BYTES) == 0)
				g_tb.phase = TB_PH_DMA_POOL;
			return;
		}

		if (streaming) {
			uint32_t inst = (b == MT7996_PHY_BAND_6G) ? 2u : 1u;

			g_tb.cur_icap = (uint8_t)inst;
			g_tb.cur_src_code = (uint8_t)inst;
			tb_win_start(b, inst, 1);
			g_tb.phase = TB_PH_WIN_WAIT;
			return;
		}

		/* Idle mode: ensure ICAP0 and window grant are free before taking a one-shot window. */
		if ((TB_R32(MT7996_ICAP_CR0(0)) & MT7996_ICAP_CR0_EN) ||
		    (TB_R32(MT7996_CAP_ROUTE_GRANT_B) & MT7996_CAP_ROUTE_GRANT_B_WINDOW))
			return;
		g_tb.cur_icap = 0u;
		g_tb.cur_src_code = 3u;
		tb_win_start(b, 0u, 0);
		g_tb.phase = TB_PH_WIN_WAIT;
		return;
	}
}
