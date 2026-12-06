// SPDX-License-Identifier: MIT
/* Multi-worker nRF24 / ESB / XN297 sniffer pipeline (esb.h).
 *
 * Detector thread reads raw 14-bit IQ slices from the MT7996 DMA ring, runs the
 * 126-channel FFT burst detector, and enqueues bursts. Worker threads pull bursts,
 * run the cascaded half-band DDC to exact 8.0 Msps, demodulate GFSK at the enabled
 * symbol rates (2 Mbps, 1 Mbps, 250 kbps), scan for ESB/legacy/XN297 packets,
 * deduplicate, fold into the per-device tracker, and emit PCAP + SSE JSON events.
 */
#define _GNU_SOURCE
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "esb.h"

#define BURST_QUEUE 512
#define WORKER_MAX 8
#define THREAD_STACK_BYTES (1u << 20)
#define DDC_PAD_US 4.0
#define WORKER_MAX_OUT 65536	/* > 8.1 ms at 8 Msps */
#define WORKER_MAX_BITS 16384
#define DEDUP_SETS 128
#define DEDUP_WAYS 4
#define DEDUP_SLOTS (DEDUP_SETS * DEDUP_WAYS)
#define DEDUP_WINDOW_NS 100000ull
#define REORDER_MAX 2048
#define FIX_LOG 32
#define FULL_SCALE_PWR (8192.0 * 8192.0)

struct job {
	struct esb_burst b;
	float dc_i, dc_q;
	float dc1_i, dc1_q;
};

struct dedup_entry {
	uint64_t t_ns;
	int channel;
	int rate_bps;
	int addr_len;
	int payload_len;
	uint8_t first_byte;
	enum esb_kind kind;
	uint16_t crc;
	uint8_t addr[ESB_ADDR_MAX];
};

struct reorder_item {
	int64_t sample;
	uint64_t t_ns;
	size_t pcap_len;
	uint8_t pcap_rec[ESB_CAP_RECORD_MAX];
	size_t json_len;
	char *json;			/* heap-allocated ONLY when SSE clients are attached (NULL otherwise) */
};

struct fix_entry {
	int64_t at;
	struct gps_fix fix;
};

struct gain_entry {
	int64_t at;
	float less_db;
};

struct worker {
	struct esb_pipe *p;
	pthread_t thread;
	int created;
	_Atomic int64_t inflight_first;
	struct esb_ddc *ddc;
	cf *iq;
	cf *iq2;
	cf *iq_filt;
	float *freq;
	float *pwr;
	float *freq_filt;
	float *pwr_filt;
	uint8_t *bits;
	float *llr;
};

struct esb_pipe {
	struct esb_pipe_cfg cfg;
	struct esb_ring_view view;
	esb_pcap_fn on_pcap;
	esb_event_fn on_event;
	void *cb_ctx;

	struct esb_detect *det;
	struct esb_tracker *trk;

	/* Runtime-toggleable flags (updated by /api/control). */
	atomic_int include_payload;
	atomic_int try_xn297;
	atomic_int try_legacy;
	atomic_int try_crc8;
	atomic_int emit_events;

	/* Threads & two-tier priority queue (q_hi = productive ESB channels, q_lo = discovery/other). */
	pthread_mutex_t q_lock;
	pthread_cond_t q_cv;
	struct job q_hi[BURST_QUEUE];
	int q_hi_head, q_hi_tail, q_hi_count;
	int q_hi_ch_cnt[ESB_NCHAN];
	struct job q_lo[BURST_QUEUE];
	int q_lo_head, q_lo_tail, q_lo_count;
	atomic_int quit;
	int draining, det_created, running;
	uint64_t start_seq;
	_Atomic uint64_t drain_upto;
	pthread_t det_thread;
	struct worker workers[WORKER_MAX];

	/* Deduplication 4-way set-associative cache (512 entries, O(1) under dedup_lock). */
	pthread_mutex_t dedup_lock;
	struct dedup_entry dedup[DEDUP_SETS][DEDUP_WAYS];
	uint8_t dedup_pos[DEDUP_SETS];

	/* Timestamp-ordered output buffer (serializes parallel workers before PCAP/SSE emit). */
	pthread_mutex_t out_lock;
	struct reorder_item *reorder;
	int reorder_n;
	_Atomic int reorder_count;
	uint64_t last_emit_ns;

	/* Clock / GPS / gain logs. */
	pthread_mutex_t meta_lock;
	uint64_t epoch_ns;
	int64_t epoch_sample;
	int clock_set;
	struct gps_clock clock;
	struct fix_entry fixes[FIX_LOG];
	int n_fixes;
	struct gain_entry gains[ESB_GAINS];
	int n_gains;
	int top_floor_ready;
	float top_floor[ESB_NCHAN];	/* per-channel noise floor power at top gain (less_db == 0) */
	int pub_tracking;
	uint64_t pub_follow_lo, pub_follow_hi;
	_Atomic uint32_t lo_gen;
	_Atomic uint32_t rf_gen;
	double pending_lo_hz;
	int pending_ch_min, pending_ch_max, pending_ch_strict;
	uint64_t pending_after_seq;

	/* On-demand Weak-Signal Focus / Target Lock state (protected by meta_lock; fast flag atomic). */
	atomic_int focus_active;
	struct esb_focus_target focus;
	struct esb_steering2 focus_hs;

	/* Counters. */
	_Atomic int q_depth;
	_Atomic uint64_t slices, slices_lost;
	_Atomic uint64_t bursts, bursts_dropped, bursts_lapped;
	_Atomic uint64_t ddc_fast, ddc_mrc, ddc_batched;
	_Atomic uint64_t irc_attempts, irc_recovered, mmse_irc_used;
	_Atomic uint64_t sic_attempts, sic_recovered;
	_Atomic uint64_t mlse_attempts, mlse_recovered;
	_Atomic uint64_t packets, packets_confirmed, duplicates;
	_Atomic uint64_t chase1_repaired, chase2_repaired, chase3_repaired, preamble_rescued;
	_Atomic uint64_t focus_target_hits;
	_Atomic uint64_t located, clock_sets;
	_Atomic int64_t newest_sample;
	_Atomic uint64_t ch_bursts[ESB_NCHAN];
	_Atomic uint64_t ch_dropped[ESB_NCHAN];
	_Atomic uint64_t ch_packets[ESB_NCHAN];
	_Atomic uint32_t ch_win_bursts[ESB_NCHAN];
	_Atomic uint32_t ch_win_pkts[ESB_NCHAN];
	_Atomic int64_t ch_last_pkt[ESB_NCHAN];
	_Atomic int64_t ch_last_unconf[ESB_NCHAN];
	_Atomic int64_t ch_last_2m[ESB_NCHAN];
	_Atomic int64_t ch_last_slow[ESB_NCHAN];

	/* Adaptive hop-follow state (updated in detector_main). */
	atomic_int tracking;
	atomic_int tracked_channels;
	int64_t follow_next_scan;
	int64_t follow_scan_until;
	int64_t follow_last_chase;
	int follow_in_chase;
	uint64_t follow_lo, follow_hi;
	int64_t follow_chased_pkt[ESB_NCHAN];
};

static double pwr_to_dbfs(double pwr)
{
	if (pwr <= 1e-12)
		return -120.0;
	return 10.0 * log10(pwr / FULL_SCALE_PWR);
}

static float gain_at_locked(const struct esb_pipe *p, int64_t sample)
{
	float less = 0.0f;

	for (int i = 0; i < p->n_gains; i++) {
		if (p->gains[i].at <= sample)
			less = p->gains[i].less_db;
	}
	return less;
}

static int fix_at_locked(const struct esb_pipe *p, int64_t sample, struct gps_fix *out)
{
	const int64_t max_age = (int64_t)llround(ESB_FIX_KEEPS_S * p->cfg.fs);
	int best = -1;

	for (int i = 0; i < p->n_fixes; i++) {
		if (p->fixes[i].at <= sample && sample - p->fixes[i].at <= max_age)
			best = i;
	}
	if (best < 0)
		return 0;
	*out = p->fixes[best].fix;
	return 1;
}

uint64_t esb_pipe_time_ns(struct esb_pipe *p, int64_t sample)
{
	pthread_mutex_lock(&p->meta_lock);
	uint64_t epoch = p->epoch_ns;
	int64_t base = p->epoch_sample;
	pthread_mutex_unlock(&p->meta_lock);

	double dt_s = (double)(sample - base) / p->cfg.fs;
	int64_t delta_ns = (int64_t)llround(dt_s * 1e9);

	if (delta_ns < 0 && (uint64_t)(-delta_ns) > epoch)
		return 0ull;
	return epoch + (uint64_t)delta_ns;
}

static int is_duplicate(struct esb_pipe *p, const struct esb_packet *pkt, const struct esb_rx_meta *m)
{
	int dup = 0;
	uint8_t fb = pkt->payload_len > 0 ? pkt->payload[0] : 0;
	unsigned int set = ((unsigned int)pkt->crc ^ ((unsigned int)m->channel << 5) ^ (unsigned int)fb) &
			   (DEDUP_SETS - 1u);

	pthread_mutex_lock(&p->dedup_lock);
	for (int w = 0; w < DEDUP_WAYS; w++) {
		const struct dedup_entry *e = &p->dedup[set][w];

		if (!e->addr_len)
			continue;
		uint64_t dt = m->t_ns >= e->t_ns ? m->t_ns - e->t_ns : e->t_ns - m->t_ns;

		if (dt <= DEDUP_WINDOW_NS && e->channel == m->channel && e->rate_bps == m->rate_bps &&
		    e->kind == pkt->kind && e->addr_len == pkt->addr_len &&
		    e->payload_len == pkt->payload_len && e->first_byte == fb && e->crc == pkt->crc &&
		    memcmp(e->addr, pkt->addr, (size_t)pkt->addr_len) == 0) {
			dup = 1;
			break;
		}
	}
	if (!dup) {
		uint8_t slot = p->dedup_pos[set];
		struct dedup_entry *e = &p->dedup[set][slot];

		p->dedup_pos[set] = (uint8_t)((slot + 1u) & (DEDUP_WAYS - 1u));
		e->t_ns = m->t_ns;
		e->channel = m->channel;
		e->rate_bps = m->rate_bps;
		e->addr_len = pkt->addr_len;
		e->payload_len = pkt->payload_len;
		e->first_byte = fb;
		e->kind = pkt->kind;
		e->crc = pkt->crc;
		memcpy(e->addr, pkt->addr, (size_t)pkt->addr_len);
	}
	pthread_mutex_unlock(&p->dedup_lock);
	return dup;
}

static int64_t reorder_watermark(struct esb_pipe *p)
{
	double max_us = p->cfg.max_burst_us > 0.0 ? p->cfg.max_burst_us : 3800.0;
	int64_t newest = atomic_load_explicit(&p->newest_sample, memory_order_relaxed);
	int64_t open_margin = (int64_t)llround((max_us + 1500.0) * 1e-6 * p->cfg.fs);
	int64_t wm = newest > open_margin ? newest - open_margin : 0;

	/* O(1) queue bound: both queues are enqueued in non-decreasing b.last order,
	 * so any queued burst starts no earlier than head.b.first - open_margin. */
	pthread_mutex_lock(&p->q_lock);
	if (p->q_hi_count > 0) {
		int64_t qf = p->q_hi[p->q_hi_head].b.first;
		int64_t qbound = qf > open_margin ? qf - open_margin : 0;

		if (qbound < wm)
			wm = qbound;
	}
	if (p->q_lo_count > 0) {
		int64_t qf = p->q_lo[p->q_lo_head].b.first;
		int64_t qbound = qf > open_margin ? qf - open_margin : 0;

		if (qbound < wm)
			wm = qbound;
	}
	pthread_mutex_unlock(&p->q_lock);

	for (int i = 0; i < p->cfg.workers; i++) {
		int64_t f = atomic_load_explicit(&p->workers[i].inflight_first, memory_order_acquire);

		if (f < wm)
			wm = f;
	}
	return wm;
}

static inline int reorder_less(const struct reorder_item *a, const struct reorder_item *b)
{
	return a->t_ns < b->t_ns || (a->t_ns == b->t_ns && a->sample < b->sample);
}

static void reorder_push_locked(struct esb_pipe *p, const struct reorder_item *it)
{
	int i = p->reorder_n++;

	while (i > 0) {
		int parent = (i - 1) >> 1;

		if (!reorder_less(it, &p->reorder[parent]))
			break;
		p->reorder[i] = p->reorder[parent];
		i = parent;
	}
	p->reorder[i] = *it;
}

static struct reorder_item reorder_pop_locked(struct esb_pipe *p)
{
	struct reorder_item top = p->reorder[0];
	struct reorder_item last = p->reorder[--p->reorder_n];

	if (p->reorder_n > 0) {
		int i = 0, n = p->reorder_n;

		for (;;) {
			int l = 2 * i + 1, r = l + 1, sm = i;

			if (l < n && reorder_less(&p->reorder[l], &last))
				sm = l;
			if (r < n && reorder_less(&p->reorder[r], sm == i ? &last : &p->reorder[sm]))
				sm = r;
			if (sm == i)
				break;
			p->reorder[i] = p->reorder[sm];
			i = sm;
		}
		p->reorder[i] = last;
	}
	return top;
}

static void emit_reorder_item(struct esb_pipe *p, struct reorder_item *it)
{
	if (p->on_pcap && it->pcap_len > 0)
		p->on_pcap(p->cb_ctx, it->pcap_rec, it->pcap_len);
	if (p->on_event && it->json && it->json_len > 0)
		p->on_event(p->cb_ctx, it->json, it->json_len);
	free(it->json);
	it->json = NULL;
}

static void flush_reorder(struct esb_pipe *p, int force)
{
	int64_t wm = force ? INT64_MAX : reorder_watermark(p);

	pthread_mutex_lock(&p->out_lock);
	int popped = 0;

	while (p->reorder_n > 0 && (force || p->reorder[0].sample <= wm)) {
		struct reorder_item it = reorder_pop_locked(p);

		if (it.t_ns > p->last_emit_ns)
			p->last_emit_ns = it.t_ns;
		emit_reorder_item(p, &it);
		popped = 1;
	}
	if (popped)
		atomic_store_explicit(&p->reorder_count, p->reorder_n, memory_order_relaxed);
	pthread_mutex_unlock(&p->out_lock);
}

static void enqueue_reorder(struct esb_pipe *p, const struct reorder_item *it)
{
	pthread_mutex_lock(&p->out_lock);
	if (p->reorder_n >= REORDER_MAX) {
		struct reorder_item overflow = reorder_pop_locked(p);

		if (overflow.t_ns > p->last_emit_ns)
			p->last_emit_ns = overflow.t_ns;
		emit_reorder_item(p, &overflow);
	}
	reorder_push_locked(p, it);
	atomic_store_explicit(&p->reorder_count, p->reorder_n, memory_order_relaxed);
	pthread_mutex_unlock(&p->out_lock);
}

#define SCAN_SPANS_MAX 64

struct demod_outcome {
	int hits;
	int target_hits;
	int non_target_hits;
	int clean_target_s0, clean_target_s1;
	int have_sic_cand;
	struct esb_packet sic_pkt;
	int sic_sps;
	int sic_start;
	double sic_cfo_rad;
	float sic_pwr;
};

struct scan_ctx {
	struct esb_pipe *p;
	const struct esb_burst *b;
	const float *pwr;
	int nf;
	int slice_off;
	int64_t out_start;
	int rate_bps;
	int sps;
	double cfo_hz;
	float sig_pwr;
	float rssi_dbfs;
	float noise_dbfs;
	int hits;
	int strong_hits;
	int target_hits;
	struct esb_focus_target focus;
	struct demod_outcome *outcome;
	struct esb_bit_span spans[SCAN_SPANS_MAX];
	int n_spans;
};

static int packet_span_bits(const struct esb_packet *p)
{
	int extra = 0;

	if (p->kind == ESB_ENHANCED || p->kind == ESB_XN297_ENHANCED)
		extra = 9;
	else if (p->kind == ESB_EXT9)
		extra = 1;
	return (p->addr_len + p->payload_len + p->crc_len) * 8 + extra;
}

static void on_packet_found(void *vctx, const struct esb_packet *pkt_in)
{
	struct scan_ctx *sc = vctx;
	struct esb_pipe *p = sc->p;
	struct esb_packet resolved;
	const struct esb_packet *pkt = pkt_in;
	struct esb_rx_meta meta;

	if (sc->n_spans < SCAN_SPANS_MAX && pkt_in->bit_offset >= 0) {
		sc->spans[sc->n_spans].start = pkt_in->bit_offset;
		sc->spans[sc->n_spans].end = pkt_in->bit_offset + packet_span_bits(pkt_in);
		sc->n_spans++;
	}

	if (pkt_in->kind == ESB_EXT9 && pkt_in->ambig_leg32 && pkt_in->payload_len == ESB_PAYLOAD_MAX &&
	    esb_track_prefers_legacy(p->trk, pkt_in->addr, pkt_in->addr_len, sc->rate_bps)) {
		resolved = *pkt_in;
		resolved.kind = ESB_LEGACY;
		resolved.ambig_leg32 = 0;
		resolved.crc = (uint16_t)(((uint16_t)(pkt_in->payload[31] & 1u) << 15) | (pkt_in->crc >> 1));
		resolved.payload[0] = (uint8_t)(0x80u | (pkt_in->payload[0] >> 1));
		for (int k = 1; k < ESB_PAYLOAD_MAX; k++)
			resolved.payload[k] = (uint8_t)((pkt_in->payload[k - 1] << 7) | (pkt_in->payload[k] >> 1));
		pkt = &resolved;
	}

	memset(&meta, 0, sizeof(meta));
	double sample_off = (double)pkt->bit_offset * (double)sc->sps * (p->cfg.fs / ESB_CHAN_FS_HZ);
	int64_t pkt_sample = sc->out_start + (int64_t)llround(sample_off);

	meta.t_ns = esb_pipe_time_ns(p, pkt_sample);
	meta.channel = sc->b->channel;
	meta.rate_bps = sc->rate_bps;

	/* Measure per-packet local signal power so a weak camera packet sharing a burst with
	 * a strong nearby monitor packet reports its own true RSSI. */
	float pkt_pwr = sc->sig_pwr;

	if (sc->pwr && sc->nf > 0) {
		int p_s0 = sc->slice_off + pkt->bit_offset * sc->sps;
		int p_bits = (pkt->addr_len + pkt->payload_len + pkt->crc_len) * 8;
		int p_s1 = p_s0 + p_bits * sc->sps;

		if (p_s0 < 0)
			p_s0 = 0;
		if (p_s1 > sc->nf)
			p_s1 = sc->nf;
		if (p_s1 > p_s0 + 8) {
			double sum = 0.0;

			for (int k = p_s0; k < p_s1; k++)
				sum += (double)sc->pwr[k];
			pkt_pwr = (float)(sum / (double)(p_s1 - p_s0));
		}
	}
	meta.rssi_dbfs = (float)pwr_to_dbfs((double)pkt_pwr);
	meta.noise_dbfs = sc->noise_dbfs;
	meta.cfo_hz = (float)sc->cfo_hz;

	pthread_mutex_lock(&p->meta_lock);
	float less_db = gain_at_locked(p, pkt_sample);
	int ch = sc->b->channel;
	if (less_db == 0.0f && ch >= 0 && ch < ESB_NCHAN && sc->b->floor > 0.0f)
		p->top_floor[ch] = sc->b->floor;
	float top_floor = (ch >= 0 && ch < ESB_NCHAN) ? p->top_floor[ch] : 0.0f;
	meta.has_fix = fix_at_locked(p, pkt_sample, &meta.fix);
	pthread_mutex_unlock(&p->meta_lock);

	if (less_db != ESB_GAIN_UNKNOWN) {
		if (p->cfg.have_cal) {
			meta.have_dbm = 1;
			meta.rssi_dbm = meta.rssi_dbfs + p->cfg.cal_db + less_db;
			meta.noise_dbm = meta.noise_dbfs + p->cfg.cal_db + less_db;
		} else if (p->cfg.have_noise && sc->b->floor > 0.0f) {
			float own = sc->b->floor;

			if (less_db > 0.0f && top_floor > 0.0f)
				own = fminf(own, top_floor * powf(10.0f, -less_db / 10.0f));
			meta.have_dbm = 1;
			meta.rssi_dbm = p->cfg.noise_dbm + 10.0f * log10f(pkt_pwr / (own + 1e-20f) + 1e-20f);
			meta.noise_dbm = p->cfg.noise_dbm + 10.0f * log10f(sc->b->floor / (own + 1e-20f) + 1e-20f);
		}
	}

	if (is_duplicate(p, pkt, &meta)) {
		atomic_fetch_add(&p->duplicates, 1);
		return;
	}

	int conf_state = esb_track_add(p->trk, pkt, &meta);

	if (conf_state < 0)
		return;		/* Preamble-shifted shadow of an active confirmed device on this channel. */

	sc->hits++;
	if (pkt->crc_len == 2 && (pkt->kind != ESB_LEGACY || pkt->addr_len == ESB_ADDR_MAX))
		sc->strong_hits++;
	atomic_fetch_add(&p->packets, 1);
	if (pkt->repaired == 1)
		atomic_fetch_add_explicit(&p->chase1_repaired, 1, memory_order_relaxed);
	else if (pkt->repaired == 2)
		atomic_fetch_add_explicit(&p->chase2_repaired, 1, memory_order_relaxed);
	else if (pkt->repaired >= 3)
		atomic_fetch_add_explicit(&p->chase3_repaired, 1, memory_order_relaxed);
	if (sc->focus.active) {
		int is_tgt = esb_focus_addr_match(pkt->addr, pkt->addr_len, sc->focus.addr,
						  sc->focus.addr_len, sc->focus.prefix_bits);

		if (is_tgt) {
			sc->target_hits++;
			atomic_fetch_add_explicit(&p->focus_target_hits, 1, memory_order_relaxed);
			if (sc->outcome) {
				sc->outcome->target_hits++;
				if (pkt->repaired == 0 && pkt->crc_len == 2 &&
				    sc->outcome->clean_target_s1 <= sc->outcome->clean_target_s0) {
					int s0 = sc->slice_off + pkt->bit_offset * sc->sps;
					int s1 = s0 + packet_span_bits(pkt) * sc->sps;

					if (s0 < 0)
						s0 = 0;
					if (s1 > s0 + 32) {
						sc->outcome->clean_target_s0 = s0;
						sc->outcome->clean_target_s1 = s1;
					}
				}
			}
		} else if (sc->outcome) {
			sc->outcome->non_target_hits++;
			if ((pkt->kind == ESB_ENHANCED || pkt->kind == ESB_LEGACY || pkt->kind == ESB_EXT9) &&
			    (!sc->outcome->have_sic_cand || pkt_pwr > sc->outcome->sic_pwr)) {
				sc->outcome->have_sic_cand = 1;
				sc->outcome->sic_pkt = *pkt;
				sc->outcome->sic_sps = sc->sps;
				sc->outcome->sic_start = sc->slice_off + (pkt->bit_offset - 8) * sc->sps;
				sc->outcome->sic_cfo_rad = sc->cfo_hz * (2.0 * M_PI / ESB_CHAN_FS_HZ);
				sc->outcome->sic_pwr = pkt_pwr;
			}
		}
	}
	if (pkt->preamble_rescued)
		atomic_fetch_add_explicit(&p->preamble_rescued, 1, memory_order_relaxed);
	if (sc->b->channel >= 0 && sc->b->channel < ESB_NCHAN)
		atomic_fetch_add_explicit(&p->ch_packets[sc->b->channel], 1, memory_order_relaxed);
	if (meta.has_fix)
		atomic_fetch_add(&p->located, 1);

	if (conf_state == 0) {
		/* Record recent unconfirmed CRC-16 hits within +-550 kHz CFO so a weak device
		 * collecting its 2nd hit for confirmation is never throttled by dead_ch. */
		if (sc->b->channel >= 0 && sc->b->channel < ESB_NCHAN && pkt->crc_len == 2 &&
		    fabs(sc->cfo_hz) <= 550000.0)
			atomic_store_explicit(&p->ch_last_unconf[sc->b->channel], pkt_sample, memory_order_relaxed);
	} else if (conf_state > 0) {
		atomic_fetch_add(&p->packets_confirmed, 1);
		/* Only promote a channel to the high-priority queue (and hop-follow set) on
		 * confirmed CRC-16 packets within +-550 kHz CFO so stray BLE/Wi-Fi hits AND
		 * +-1 MHz adjacent-channel CFO shoulders (e.g. ch 94 bleeding into ch 95 at -800 kHz)
		 * never pollute follow_set or steal worker capacity from true channels. */
		if (sc->b->channel >= 0 && sc->b->channel < ESB_NCHAN && pkt->crc_len == 2 &&
		    fabs(sc->cfo_hz) <= 550000.0) {
			int c = sc->b->channel;
			uint32_t prev_wp = atomic_fetch_add_explicit(&p->ch_win_pkts[c], 1, memory_order_relaxed);
			uint32_t cur_wb = atomic_load_explicit(&p->ch_win_bursts[c], memory_order_relaxed);

			/* Instant FHSS hop wake-up: if a previously dead/quiet channel decodes a
			 * confirmed CRC-16 packet, reset stale zero-packet history so the channel
			 * promotes immediately into q_hi instead of staying trapped in dead_ch. */
			if ((prev_wp + 1u) * 50u < cur_wb) {
				atomic_store_explicit(&p->ch_win_bursts[c], 1, memory_order_relaxed);
				atomic_store_explicit(&p->ch_win_pkts[c], 2, memory_order_relaxed);
			}
			atomic_store_explicit(&p->ch_last_pkt[c], pkt_sample, memory_order_relaxed);
			if (sc->rate_bps >= 1500000)
				atomic_store_explicit(&p->ch_last_2m[c], pkt_sample, memory_order_relaxed);
			else
				atomic_store_explicit(&p->ch_last_slow[c], pkt_sample, memory_order_relaxed);
		}
	}

	int inc_pay = atomic_load(&p->include_payload);
	int want_ev = p->on_event && atomic_load_explicit(&p->emit_events, memory_order_relaxed);

	if (p->on_pcap || want_ev) {
		struct reorder_item it;

		it.sample = pkt_sample;
		it.t_ns = meta.t_ns;
		it.pcap_len = p->on_pcap ? esb_cap_record(it.pcap_rec, pkt, &meta, inc_pay) : 0;
		it.json = NULL;
		it.json_len = 0;
		if (want_ev) {
			char jtmp[1024];
			int jlen = esb_packet_json(pkt, &meta, conf_state > 0, inc_pay, jtmp, sizeof(jtmp));

			if (jlen > 0) {
				it.json = malloc((size_t)jlen + 1u);
				if (it.json) {
					memcpy(it.json, jtmp, (size_t)jlen + 1u);
					it.json_len = (size_t)jlen;
				}
			}
		}
		enqueue_reorder(p, &it);
	}
}

static void pipe_snapshot_focus(struct esb_pipe *p, struct esb_focus_target *ft,
				struct esb_steering2 *hs, uint32_t *rf_gen_out)
{
	if (rf_gen_out)
		*rf_gen_out = atomic_load_explicit(&p->rf_gen, memory_order_acquire);
	if (!atomic_load_explicit(&p->focus_active, memory_order_acquire)) {
		if (ft)
			memset(ft, 0, sizeof(*ft));
		if (hs)
			memset(hs, 0, sizeof(*hs));
		return;
	}
	pthread_mutex_lock(&p->meta_lock);
	if (ft)
		*ft = p->focus;
	if (hs)
		*hs = p->focus_hs;
	pthread_mutex_unlock(&p->meta_lock);
}

static int demod_and_scan(struct worker *w, const struct job *j, const cf *iq, int nsamp,
			  int64_t out_start, struct demod_outcome *outcome)
{
	struct esb_pipe *p = w->p;
	int total_hits = 0;

	if (outcome)
		memset(outcome, 0, sizeof(*outcome));
	if (nsamp < 64)
		return 0;

	struct esb_focus_target focus = { 0 };

	pipe_snapshot_focus(p, &focus, NULL, NULL);

	struct esb_scan_cfg scfg = p->cfg.scan;

	scfg.try_xn297 = atomic_load(&p->try_xn297);
	scfg.try_legacy = atomic_load(&p->try_legacy);
	scfg.crc8 = atomic_load(&p->try_crc8);

	/* Rates in descending order (2M -> 1M -> 250k). */
	static const struct {
		unsigned int mask;
		int rate_bps;
		int sps;
		double max_cfo_hz;
	} rates[3] = {
		{ ESB_RATE_MASK_2M,   2000000, 4,  900000.0 },
		{ ESB_RATE_MASK_1M,   1000000, 8,  550000.0 },
		{ ESB_RATE_MASK_250K,  250000, 32, 550000.0 },
	};

	float noise_dbfs = (float)pwr_to_dbfs((double)j->b.floor);
	int nf = esb_demod_prep(iq, nsamp, w->freq, w->pwr, NULL, NULL, NULL, NULL, NULL);

	if (nf < 160)
		return 0;

	struct esb_demod_seg segs[ESB_DEMOD_SEGS_MAX];
	int n_segs = esb_demod_segments(w->freq, w->pwr, nf, j->b.floor, segs, ESB_DEMOD_SEGS_MAX);

	int skip_slow_rates = 0;

	if (p->cfg.drop_s < 1e8 && j->b.channel >= 0 && j->b.channel < ESB_NCHAN) {
		int c = j->b.channel;
		int64_t win = (int64_t)llround(30.0 * p->cfg.fs);
		int64_t l2m = atomic_load_explicit(&p->ch_last_2m[c], memory_order_relaxed);
		int64_t lsl = atomic_load_explicit(&p->ch_last_slow[c], memory_order_relaxed);
		uint64_t cb = atomic_load_explicit(&p->ch_bursts[c], memory_order_relaxed);

		/* On a confirmed 2M-only channel, only probe 1M/250k on 1 in 16 2M-miss bursts
		 * so collided/noise bursts don't waste 1.8 ms/burst scanning unused slower rates. */
		if (j->b.last - l2m <= win && j->b.last - lsl > win && (cb & 15u) != 0)
			skip_slow_rates = 1;
	}

	for (int si = 0; si < n_segs; si++) {
		double mean_w = segs[si].mean_freq;
		float mean_pwr = segs[si].mean_pwr;
		float p_thr = segs[si].p_thr;
		int act_first = segs[si].first;
		int act_last = segs[si].last;
		double cfo_hz = mean_w * (ESB_CHAN_FS_HZ / (2.0 * M_PI));

		if (fabs(cfo_hz) > 900000.0)
			continue;
		/* If a segment is > +-550 kHz off-center and the true neighbor channel (+-1 MHz)
		 * is already actively decoding, skip redundant adjacent-shoulder demodulation. */
		if (p->cfg.drop_s < 1e8 && fabs(cfo_hz) > 550000.0 &&
		    j->b.channel >= 0 && j->b.channel < ESB_NCHAN) {
			int adj = j->b.channel + (cfo_hz > 0.0 ? 1 : -1);

			if (adj >= 0 && adj < ESB_NCHAN) {
				int64_t adj_lp = atomic_load_explicit(&p->ch_last_pkt[adj], memory_order_relaxed);
				int64_t win30 = (int64_t)llround(30.0 * p->cfg.fs);

				if (adj_lp > 0 && j->b.last - adj_lp <= win30)
					continue;
			}
		}
		float sig_pwr = mean_pwr > 0.0f ? mean_pwr : j->b.power;
		float rssi_dbfs = (float)pwr_to_dbfs((double)sig_pwr);
		int narrow_fsk_checked = 0, narrow_fsk_ok = 1;

		for (int r = 0; r < 3; r++) {
			if (!(p->cfg.rate_mask & rates[r].mask))
				continue;
			if (r > 0 && skip_slow_rates)
				break;
			if (fabs(cfo_hz) > rates[r].max_cfo_hz)
				continue;
			if (nf < 40 * rates[r].sps)
				continue;
			/* Shortest 250 kbps packet is 49 bits = 196 us (1568 samples @ 8 Msps). */
			if (rates[r].rate_bps == 250000 && (act_last - act_first) < 1200)
				continue;
			/* Before spending cycles on 1M/250k after a 2M miss, reject high-SNR (> +14 dB
			 * wideband) OFDM/Wi-Fi bursts whose mean |freq - mean_w| exceeds 0.65 rad.
			 * Weak bursts (<= +14 dB wideband) skip this check so FM clicks in the 4.5 MHz
			 * wideband channel never suppress rate-matched pre-LPF demodulation. */
			if (r > 0 && !narrow_fsk_checked) {
				if (j->b.floor > 0.0f && mean_pwr > 25.0f * j->b.floor) {
					float fsum = 0.0f;
					int fn = 0;
					const float mf = (float)mean_w;

					for (int i = act_first; i < act_last; i += 8) {
						if (w->pwr[i] >= p_thr) {
							fsum += fabsf(w->freq[i] - mf);
							fn++;
						}
					}
					narrow_fsk_ok = (fn < 8) || (fsum <= 0.65f * (float)fn);
				}
				narrow_fsk_checked = 1;
			}
			if (r > 0 && !narrow_fsk_ok)
				break;

			int slice_off = 0;
			int abs_slice_off = 0;
			int nbits = 0;
			double eff_cfo_hz = cfo_hz;
			double mlse_init_w = mean_w;

			if (r == 0) {
				nbits = esb_demod_slice_soft(w->freq, w->pwr, nf, act_first, act_last,
							     rates[r].sps, mean_w, p_thr,
							     w->bits, w->llr, WORKER_MAX_BITS, &slice_off);
				abs_slice_off = slice_off;
			} else {
				/* Rate-matched 1M (fc=650 kHz) / 250k (fc=360 kHz) pre-discriminator LPF
				 * after derotating the segment by wideband -mean_w. */
				int pad_f = 4 * rates[r].sps + 32;
				int seg_lo = act_first > pad_f ? act_first - pad_f : 0;
				int seg_hi = act_last + pad_f + 1 < nsamp ? act_last + pad_f + 1 : nsamp;
				int seg_n = seg_hi - seg_lo;

				if (seg_n < 40 * rates[r].sps)
					continue;
				if (esb_demod_prefilter(iq + seg_lo, seg_n, mean_w, rates[r].sps, w->iq_filt) <= 0)
					continue;
				double filt_mw = 0.0;
				float filt_mp = 0.0f, filt_pthr = 0.0f;
				int filt_af = 0, filt_al = 0;
				int nf_filt = esb_demod_prep(w->iq_filt, seg_n, w->freq_filt, w->pwr_filt,
							     &filt_mw, &filt_mp, &filt_pthr, &filt_af, &filt_al);

				if (nf_filt < 40 * rates[r].sps)
					continue;
				eff_cfo_hz = (mean_w + filt_mw) * (ESB_CHAN_FS_HZ / (2.0 * M_PI));
				if (fabs(eff_cfo_hz) > rates[r].max_cfo_hz)
					continue;
				nbits = esb_demod_slice_soft(w->freq_filt, w->pwr_filt, nf_filt, filt_af, filt_al,
							     rates[r].sps, filt_mw, filt_pthr,
							     w->bits, w->llr, WORKER_MAX_BITS, &slice_off);
				abs_slice_off = seg_lo + slice_off;
				mlse_init_w = mean_w + filt_mw;
			}

			if (nbits < 40)
				continue;

			int64_t rate_start = out_start + (int64_t)llround((double)abs_slice_off * (p->cfg.fs / ESB_CHAN_FS_HZ));
			struct scan_ctx sc = {
				.p = p,
				.b = &j->b,
				.pwr = w->pwr,
				.nf = nf,
				.slice_off = abs_slice_off,
				.out_start = rate_start,
				.rate_bps = rates[r].rate_bps,
				.sps = rates[r].sps,
				.cfo_hz = eff_cfo_hz,
				.sig_pwr = sig_pwr,
				.rssi_dbfs = rssi_dbfs,
				.noise_dbfs = noise_dbfs,
				.hits = 0,
				.focus = focus,
				.outcome = outcome,
			};

			esb_scan(w->bits, nbits, &scfg, on_packet_found, &sc);

			/* Known-address rescue (preamble-damaged packet 0 + Chase-1/2 CRC-16, or
			 * Chase-3 M=16 strictly gated on the locked Focus target's confirmed address). */
			struct esb_known_addr known[ESB_KNOWN_MAX];
			int n_known = esb_track_snapshot_known(p->trk, rates[r].rate_bps, known, ESB_KNOWN_MAX);
			int chase_cap = 2;

			if (focus.active && n_known > 0) {
				for (int ki = 0; ki < n_known; ki++) {
					if (esb_focus_addr_match(known[ki].addr, known[ki].addr_len,
								 focus.addr, focus.addr_len,
								 focus.prefix_bits)) {
						known[ki].max_chase = 3;
						chase_cap = 3;
					} else {
						known[ki].max_chase = 2;
					}
				}
			}

			if (n_known > 0)
				esb_scan_known_chase(w->bits, w->llr, nbits, &scfg, known, n_known,
						     sc.spans, sc.n_spans, chase_cap, on_packet_found, &sc);

			/* Selective 4-state GFSK Viterbi MLSE + preamble/address CFO refinement retry:
			 * triggered ONLY when Pass-1 hard slicing + Chase decoded zero strong CRC-16 hits
			 * (or zero locked target hits in Focus Mode) AND confirmed devices exist at this rate. */
			int want_mlse = (sc.strong_hits == 0) || (focus.active && sc.target_hits == 0);

			if (want_mlse && n_known > 0 &&
			    (act_last - act_first) <= 2400 * rates[r].sps &&
			    (focus.active || p->view.final ||
			     atomic_load_explicit(&p->q_depth, memory_order_relaxed) < 16)) {
				struct esb_cfo_ref cref;
				int mlse_off = 0;
				int mlse_max_bits = WORKER_MAX_BITS < 2048 ? WORKER_MAX_BITS : 2048;

				atomic_fetch_add_explicit(&p->mlse_attempts, 1, memory_order_relaxed);
				esb_demod_refine_cfo(iq, nsamp, act_first, act_last, rates[r].sps,
						     mlse_init_w, known, n_known, &cref);
				int m_nbits = esb_demod_mlse4(iq, nsamp, act_first, act_last,
							      rates[r].sps, cref.cfo_rad, cref.h_mod,
							      cref.anchor_sample, w->bits, w->llr,
							      mlse_max_bits, &mlse_off);

				if (m_nbits >= 40) {
					double m_cfo_hz = cref.cfo_rad * (ESB_CHAN_FS_HZ / (2.0 * M_PI));
					int64_t m_start = out_start +
							  (int64_t)llround((double)mlse_off * (p->cfg.fs / ESB_CHAN_FS_HZ));
					struct scan_ctx msc = {
						.p = p,
						.b = &j->b,
						.pwr = w->pwr,
						.nf = nf,
						.slice_off = mlse_off,
						.out_start = m_start,
						.rate_bps = rates[r].rate_bps,
						.sps = rates[r].sps,
						.cfo_hz = m_cfo_hz,
						.sig_pwr = sig_pwr,
						.rssi_dbfs = rssi_dbfs,
						.noise_dbfs = noise_dbfs,
						.hits = 0,
						.focus = focus,
						.outcome = outcome,
					};

					esb_scan_known_chase(w->bits, w->llr, m_nbits, &scfg, known, n_known,
							     NULL, 0, chase_cap, on_packet_found, &msc);
					if (msc.hits > 0) {
						atomic_fetch_add_explicit(&p->mlse_recovered, (uint64_t)msc.hits,
									  memory_order_relaxed);
						sc.hits += msc.hits;
						sc.strong_hits += msc.strong_hits;
						sc.target_hits += msc.target_hits;
					}
				}
			}

			total_hits += sc.hits;
			if (sc.strong_hits > 0 && (!focus.active || sc.target_hits > 0))
				break;
		}
	}
	if (outcome)
		outcome->hits = total_hits;
	return total_hits;
}

/* Pick dual-RX extraction mode from per-path burst SNR:
 * - >= +18 dB (63.1x floor) mean SNR AND >= +13 dB (20x floor) weakest active look:
 *   single-path fast path on the stronger chain (2 Mbps GFSK BER < 1e-6 on a single chain,
 *   while weak < -77 dBm streams or bursts with weak ACKs still get full coherent pre-FIR MRC). */
static inline int burst_rx_mode(const struct esb_pipe *p, const struct esb_burst *b)
{
	if (!p->view.dual_rx)
		return ESB_DDC_PATH0;
	/* In Focus Mode, always extract full dual-RX MRC so 20 Msps dual-RX buffers stay cached
	 * for zero-ring-read target steering learning (h_S) and MMSE-IRC combining. */
	if (atomic_load_explicit(&p->focus_active, memory_order_relaxed))
		return ESB_DDC_MRC;
	if (b->floor > 0.0f) {
		const float avg_thr = 63.1f * b->floor;
		const float min_thr = 20.0f * b->floor;
		int ok0 = (b->p0 >= avg_thr && b->min_p0 >= min_thr);
		int ok1 = (b->p1 >= avg_thr && b->min_p1 >= min_thr);

		if (ok0 && ok1)
			return b->p0 >= b->p1 ? ESB_DDC_PATH0 : ESB_DDC_PATH1;
		if (ok0)
			return ESB_DDC_PATH0;
		if (ok1)
			return ESB_DDC_PATH1;
	}
	return ESB_DDC_MRC;
}

static void exclude_pump_cpu(int pump_cpu)
{
	if (pump_cpu < 0 || pump_cpu >= CPU_SETSIZE)
		return;
	cpu_set_t cpus;

	CPU_ZERO(&cpus);
	if (sched_getaffinity(0, sizeof(cpus), &cpus) == 0 && CPU_COUNT(&cpus) > 1 && CPU_ISSET(pump_cpu, &cpus)) {
		CPU_CLR(pump_cpu, &cpus);
		sched_setaffinity(0, sizeof(cpus), &cpus);
	}
}

/* Focus Mode target-only heavy DSP post-pass:
 * 1. Learn/EMA-update cached 2-RX steering vector h_S from clean target bursts.
 * 2. Selective Baseband GFSK SIC: subtract strong decoded non-target ESB packet at 8 Msps and
 *    re-run target demod on the residual.
 * 3. Cached-steering 2-RX MMSE-IRC: when target still missing and h_S is valid for current rf_gen,
 *    combine dual-RX streams with w = (R_I + sigma^2 I)^{-1} h_S before blind IRC fallback. */
static int focus_heavy_post_pass(struct worker *w, const struct job *j,
				 int64_t first, int64_t last,
				 const cf *pass1_iq, int pass1_nsamp, int64_t pass1_out_start,
				 const struct demod_outcome *out1)
{
	struct esb_pipe *p = w->p;
	struct esb_focus_target focus;
	struct esb_steering2 hs;
	uint32_t cur_gen = 0;

	if (!atomic_load_explicit(&p->focus_active, memory_order_acquire) || pass1_nsamp < 64)
		return 0;
	pipe_snapshot_focus(p, &focus, &hs, &cur_gen);
	if (!focus.active)
		return 0;

	int recovered = 0;

	/* 1. Learn cached steering vector h_S from clean target bursts (dual-RX only). */
	if (p->view.dual_rx && out1->clean_target_s1 > out1->clean_target_s0 &&
	    out1->non_target_hits == 0) {
		int64_t ds_start = 0;
		int nd = esb_ddc_extract_dual_streams(w->ddc, j->b.channel, first, last,
						      j->dc_i, j->dc_q, j->dc1_i, j->dc1_q,
						      w->iq2, w->iq_filt, WORKER_MAX_OUT, &ds_start);
		int s0 = out1->clean_target_s0;
		int s1 = out1->clean_target_s1;

		if (nd >= 64 && s0 >= 0 && s1 <= nd && s1 - s0 >= 32) {
			struct esb_steering2 upd = hs;

			if (esb_steering_estimate(w->iq2 + s0, w->iq_filt + s0, s1 - s0, cur_gen, &upd)) {
				pthread_mutex_lock(&p->meta_lock);
				if (p->focus.active &&
				    atomic_load_explicit(&p->rf_gen, memory_order_relaxed) == cur_gen)
					p->focus_hs = upd;
				pthread_mutex_unlock(&p->meta_lock);
			}
		}
		return 0;
	}

	/* 2. Selective Baseband GFSK SIC when a strong non-target ESB packet decoded on target's burst.
	 * Write residual into w->iq2 (NOT w->iq_filt) because demod_and_scan() uses w->iq_filt as the
	 * non-aliasing destination of esb_demod_prefilter() for 1 Mbps and 250 kbps rates. */
	if (out1->target_hits == 0 && out1->have_sic_cand) {
		struct esb_sic_info sinfo;

		atomic_fetch_add_explicit(&p->sic_attempts, 1, memory_order_relaxed);
		if (esb_demod_gfsk_sic(pass1_iq, pass1_nsamp, &out1->sic_pkt, out1->sic_sps,
				       out1->sic_start, out1->sic_cfo_rad, w->iq2, &sinfo)) {
			struct demod_outcome sic_out;

			demod_and_scan(w, j, w->iq2, pass1_nsamp, pass1_out_start, &sic_out);
			if (sic_out.target_hits > 0) {
				atomic_fetch_add_explicit(&p->sic_recovered, (uint64_t)sic_out.target_hits,
							  memory_order_relaxed);
				recovered += sic_out.target_hits;
			}
		}
	}

	/* 3. Cached-steering 2-RX MMSE-IRC (R_I + sigma^2 I)^{-1} h_S when target still unrecovered. */
	if (p->view.dual_rx && out1->target_hits == 0 && recovered == 0 &&
	    hs.valid && hs.rf_gen == cur_gen) {
		int64_t ds_start = 0;
		int nd = esb_ddc_extract_dual_streams(w->ddc, j->b.channel, first, last,
						      j->dc_i, j->dc_q, j->dc1_i, j->dc1_q,
						      w->iq2, w->iq_filt, WORKER_MAX_OUT, &ds_start);

		if (!esb_ddc_lapped(w->ddc) && nd >= 64) {
			struct esb_irc_info minfo;
			double sigma2 = j->b.floor > 0.0f ? (double)j->b.floor : 1e-6;

			if (esb_ddc_mmse_irc_combine(w->ddc, w->iq2, w->iq_filt, nd, NULL, sigma2,
						     &hs, w->iq2, &minfo) > 0 && minfo.applied) {
				struct demod_outcome m_out;

				atomic_fetch_add_explicit(&p->mmse_irc_used, 1, memory_order_relaxed);
				atomic_fetch_add_explicit(&p->irc_attempts, 1, memory_order_relaxed);
				int h2 = demod_and_scan(w, j, w->iq2, nd, ds_start, &m_out);

				if (h2 > 0) {
					atomic_fetch_add_explicit(&p->irc_recovered, (uint64_t)h2,
								  memory_order_relaxed);
					recovered += m_out.target_hits;
				}
			}
		}
	}
	return recovered;
}

/* Selective Blind 2-RX Orthogonal-Complement IRC (w_perp) retry:
 * - Zero cost on single-RX or clean bursts without strong directional interference.
 * - Triggers on dual-RX bursts where Pass 1 failed on strong blocker / candidate-channel energy,
 *   or decoded a strong (>= +16 dB) ESB interferer that may hide a weak co-channel target.
 * - Projects y_perp = w_perp^H [x0; x1] (reusing cached 20 Msps CIC-8 buffers after MRC) and runs
 *   Pass 2 demod + CRC/Chase ONLY when a dominant directional interferer is found AND residual
 *   orthogonal-subspace power exceeds thermal noise (>= +3.4/+4.5 dB over channel floor). */
static void maybe_irc_retry(struct worker *w, const struct job *j,
			    int64_t first, int64_t last, int pass1_hits, int pass1_nsamp)
{
	struct esb_pipe *p = w->p;

	if (!p->view.dual_rx || pass1_nsamp < 200)
		return;
	if (j->b.floor > 0.0f && (j->b.p0 <= 0.1f * j->b.floor || j->b.p1 <= 0.1f * j->b.floor))
		return;
	if (p->cfg.drop_s < 1e8) {
		int q_approx = atomic_load_explicit(&p->q_depth, memory_order_relaxed);

		if (pass1_hits > 0 && q_approx >= 4)
			return;
		if (q_approx >= 24)
			return;
		int64_t newest = atomic_load_explicit(&p->newest_sample, memory_order_relaxed);

		if ((double)(newest - j->b.last) / p->cfg.fs > 0.5 * p->cfg.drop_s)
			return;
	}

	int ch_cand = 0, dead_ch = 0;
	uint64_t cb = 0;

	if (j->b.channel >= 0 && j->b.channel < ESB_NCHAN) {
		int c = j->b.channel;
		int64_t lp = atomic_load_explicit(&p->ch_last_pkt[c], memory_order_relaxed);
		int64_t lu = atomic_load_explicit(&p->ch_last_unconf[c], memory_order_relaxed);
		uint32_t wb = atomic_load_explicit(&p->ch_win_bursts[c], memory_order_relaxed);
		uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[c], memory_order_relaxed);
		int64_t win = (int64_t)llround(45.0 * p->cfg.fs);
		int64_t uwin = (int64_t)llround(5.0 * p->cfg.fs);

		ch_cand = (lp > 0 && j->b.last - lp <= win) || (lu > 0 && j->b.last - lu <= uwin);
		dead_ch = (!ch_cand && wb >= 16 && wp * 50u < wb);
		cb = atomic_load_explicit(&p->ch_bursts[c], memory_order_relaxed);
	}

	if (pass1_hits == 0) {
		int strong_blk = (j->b.floor <= 0.0f || j->b.power >= 10.0f * j->b.floor ||
				  j->b.p0 >= 10.0f * j->b.floor || j->b.p1 >= 10.0f * j->b.floor);

		if (!strong_blk && !ch_cand)
			return;
		if (p->cfg.drop_s < 1e8 && dead_ch && (cb & 3u) != 0)
			return;
	} else {
		int strong_tx = (j->b.floor <= 0.0f || j->b.power >= 40.0f * j->b.floor ||
				 j->b.p0 >= 40.0f * j->b.floor || j->b.p1 >= 40.0f * j->b.floor);

		if (!strong_tx)
			return;
	}

	int64_t out_start = 0;
	struct esb_irc_info info;
	int n_irc = esb_ddc_extract_irc(w->ddc, j->b.channel, first, last,
					j->dc_i, j->dc_q, j->dc1_i, j->dc1_q,
					w->iq, WORKER_MAX_OUT, &out_start, &info);

	if (esb_ddc_lapped(w->ddc) || n_irc < 64 || !info.applied)
		return;
	if (j->b.floor > 0.0f) {
		float res_thr = (pass1_hits > 0) ? 2.8f : 2.2f;

		if (info.peak_res_pwr < res_thr * j->b.floor)
			return;
	} else if (info.peak_res_pwr <= 1e-6f) {
		return;
	}

	atomic_fetch_add_explicit(&p->irc_attempts, 1, memory_order_relaxed);
	int hits2 = demod_and_scan(w, j, w->iq, n_irc, out_start, NULL);

	if (hits2 > 0)
		atomic_fetch_add_explicit(&p->irc_recovered, (uint64_t)hits2, memory_order_relaxed);
}

static void process_job(struct worker *w, const struct job *j)
{
	struct esb_pipe *p = w->p;
	int64_t pad = (int64_t)llround(DDC_PAD_US * 1e-6 * p->cfg.fs);
	int64_t first = j->b.first > pad ? j->b.first - pad : 0;
	int64_t last = j->b.last + pad;
	int64_t out_start = 0;
	int mode = burst_rx_mode(p, &j->b);

	if (mode == ESB_DDC_MRC)
		atomic_fetch_add_explicit(&p->ddc_mrc, 1, memory_order_relaxed);
	else
		atomic_fetch_add_explicit(&p->ddc_fast, 1, memory_order_relaxed);
	if (j->b.lo_hz > 0.0)
		esb_ddc_set_lo(w->ddc, j->b.lo_hz);
	int nsamp = esb_ddc_extract_dual(w->ddc, j->b.channel, first, last,
					 mode,
					 j->dc_i, j->dc_q, j->dc1_i, j->dc1_q,
					 w->iq, WORKER_MAX_OUT, &out_start);

	if (esb_ddc_lapped(w->ddc))
		atomic_fetch_add_explicit(&p->bursts_lapped, 1, memory_order_relaxed);
	struct demod_outcome out1;
	int hits = demod_and_scan(w, j, w->iq, nsamp, out_start, &out1);
	int focus_rec = focus_heavy_post_pass(w, j, first, last, w->iq, nsamp, out_start, &out1);

	if (focus_rec == 0)
		maybe_irc_retry(w, j, first, last, hits, nsamp);
}

static void process_job_pair(struct worker *w, const struct job *j0, const struct job *j1)
{
	struct esb_pipe *p = w->p;
	int64_t pad = (int64_t)llround(DDC_PAD_US * 1e-6 * p->cfg.fs);
	int64_t f0 = j0->b.first > pad ? j0->b.first - pad : 0;
	int64_t l0 = j0->b.last + pad;
	int64_t f1 = j1->b.first > pad ? j1->b.first - pad : 0;
	int64_t l1 = j1->b.last + pad;
	int64_t os0 = 0, os1 = 0;
	int n0 = 0, n1 = 0;
	int m0 = burst_rx_mode(p, &j0->b);
	int m1 = burst_rx_mode(p, &j1->b);

	atomic_fetch_add_explicit(&p->ddc_batched, 2, memory_order_relaxed);
	atomic_fetch_add_explicit(m0 == ESB_DDC_MRC ? &p->ddc_mrc : &p->ddc_fast, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(m1 == ESB_DDC_MRC ? &p->ddc_mrc : &p->ddc_fast, 1, memory_order_relaxed);
	if (j0->b.lo_hz > 0.0)
		esb_ddc_set_lo(w->ddc, j0->b.lo_hz);
	esb_ddc_extract2_dual(w->ddc,
			      j0->b.channel, f0, l0, m0, w->iq, WORKER_MAX_OUT, &os0, &n0,
			      j1->b.channel, f1, l1, m1, w->iq2, WORKER_MAX_OUT, &os1, &n1,
			      j0->dc_i, j0->dc_q, j0->dc1_i, j0->dc1_q);
	if (esb_ddc_lapped(w->ddc))
		atomic_fetch_add_explicit(&p->bursts_lapped, 1, memory_order_relaxed);
	struct demod_outcome out0, out1;
	int hits0 = demod_and_scan(w, j0, w->iq, n0, os0, &out0);

	maybe_irc_retry(w, j0, f0, l0, hits0, n0);
	int hits1 = demod_and_scan(w, j1, w->iq2, n1, os1, &out1);

	maybe_irc_retry(w, j1, f1, l1, hits1, n1);
}

static void *worker_main(void *arg)
{
	struct worker *w = arg;
	struct esb_pipe *p = w->p;

	/* Keep workers at default nice 0 and off pump_cpu so they never contend with the nice -20 pump. */
	exclude_pump_cpu(p->cfg.pump_cpu);
	const int64_t lo_max_lag = (int64_t)llround(0.032 * p->cfg.fs);
	const int64_t batch_min_len = (int64_t)llround(0.0005 * p->cfg.fs);
	const int can_batch = (p->cfg.fs >= 150000000.0 && p->cfg.drop_s < 1e8);
	unsigned int rr = 0;

	for (;;) {
		struct job j, j2;
		int has_j2 = 0;

		pthread_mutex_lock(&p->q_lock);
		while (p->q_hi_count == 0 && p->q_lo_count == 0 &&
		       !atomic_load_explicit(&p->quit, memory_order_relaxed) && !p->draining)
			pthread_cond_wait(&p->q_cv, &p->q_lock);
		if (atomic_load_explicit(&p->quit, memory_order_relaxed) ||
		    (p->q_hi_count == 0 && p->q_lo_count == 0)) {
			pthread_mutex_unlock(&p->q_lock);
			break;
		}
		/* In live mode, eagerly purge expired bursts from BOTH queues under q_lock so stale
		 * entries never stall reorder_watermark() or waste worker wakeups. */
		if (p->cfg.drop_s < 1e8) {
			int64_t newest = atomic_load_explicit(&p->newest_sample, memory_order_relaxed);
			int64_t hi_max_lag = (int64_t)llround(p->cfg.drop_s * p->cfg.fs);

			while (p->q_hi_count > 0 && newest - p->q_hi[p->q_hi_head].b.last > hi_max_lag) {
				int dch = p->q_hi[p->q_hi_head].b.channel;

				p->q_hi_head = (p->q_hi_head + 1) % BURST_QUEUE;
				p->q_hi_count--;
				if (dch >= 0 && dch < ESB_NCHAN && p->q_hi_ch_cnt[dch] > 0)
					p->q_hi_ch_cnt[dch]--;
				atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
				if (dch >= 0 && dch < ESB_NCHAN)
					atomic_fetch_add_explicit(&p->ch_dropped[dch], 1, memory_order_relaxed);
			}
			while (p->q_lo_count > 0 && newest - p->q_lo[p->q_lo_head].b.last > lo_max_lag) {
				int dch = p->q_lo[p->q_lo_head].b.channel;

				p->q_lo_head = (p->q_lo_head + 1) % BURST_QUEUE;
				p->q_lo_count--;
				atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
				if (dch >= 0 && dch < ESB_NCHAN)
					atomic_fetch_add_explicit(&p->ch_dropped[dch], 1, memory_order_relaxed);
			}
			if (p->q_hi_count == 0 && p->q_lo_count == 0) {
				atomic_store_explicit(&p->q_depth, 0, memory_order_relaxed);
				pthread_mutex_unlock(&p->q_lock);
				continue;
			}
		}
		/* Serve q_hi with 7:1 priority, reserving 1-in-8 slots for q_lo so weak/unconfirmed
		 * transmitters are discovered promptly while dedicating 87.5% of capacity to q_hi. */
		if (p->q_hi_count > 0 && (p->q_lo_count == 0 || ((++rr) & 7u) != 0)) {
			j = p->q_hi[p->q_hi_head];
			p->q_hi_head = (p->q_hi_head + 1) % BURST_QUEUE;
			p->q_hi_count--;
			if (j.b.channel >= 0 && j.b.channel < ESB_NCHAN && p->q_hi_ch_cnt[j.b.channel] > 0)
				p->q_hi_ch_cnt[j.b.channel]--;

			/* Pair with an overlapping burst on a different channel in q_hi so both
			 * share one 160 Msps ring read + NEON unpack pass (works for Fast+Fast,
			 * Fast+MRC, and MRC+MRC pairs, cutting worker DRAM bandwidth in half). */
			int64_t len0 = j.b.last - j.b.first;

			if (can_batch && !atomic_load_explicit(&p->focus_active, memory_order_relaxed) &&
			    len0 >= batch_min_len && p->q_hi_count > 0) {
				int scan_n = p->q_hi_count < 32 ? p->q_hi_count : 32;

				for (int k = 0; k < scan_n; k++) {
					int idx = (p->q_hi_head + k) % BURST_QUEUE;
					const struct job *cand = &p->q_hi[idx];
					int64_t len1 = cand->b.last - cand->b.first;

					if (cand->b.channel == j.b.channel || cand->b.lo_hz != j.b.lo_hz || len1 < batch_min_len)
						continue;
					int64_t ov_f = j.b.first > cand->b.first ? j.b.first : cand->b.first;
					int64_t ov_l = j.b.last < cand->b.last ? j.b.last : cand->b.last;
					int64_t min_l = len0 < len1 ? len0 : len1;

					if (ov_l - ov_f >= (min_l >> 1)) {
						j2 = *cand;
						/* Shift preceding k entries forward by 1 to close the slot. */
						for (int m = k; m > 0; m--) {
							int dst = (p->q_hi_head + m) % BURST_QUEUE;
							int src = (p->q_hi_head + m - 1) % BURST_QUEUE;

							p->q_hi[dst] = p->q_hi[src];
						}
						p->q_hi_head = (p->q_hi_head + 1) % BURST_QUEUE;
						p->q_hi_count--;
						if (j2.b.channel >= 0 && j2.b.channel < ESB_NCHAN &&
						    p->q_hi_ch_cnt[j2.b.channel] > 0)
							p->q_hi_ch_cnt[j2.b.channel]--;
						has_j2 = 1;
						break;
					}
				}
			}
		} else {
			j = p->q_lo[p->q_lo_head];
			p->q_lo_head = (p->q_lo_head + 1) % BURST_QUEUE;
			p->q_lo_count--;
		}
		int64_t inf_first = (has_j2 && j2.b.first < j.b.first) ? j2.b.first : j.b.first;

		atomic_store_explicit(&p->q_depth, p->q_hi_count + p->q_lo_count, memory_order_relaxed);
		atomic_store_explicit(&w->inflight_first, inf_first, memory_order_release);
		pthread_mutex_unlock(&p->q_lock);

		/* Drop bursts older than drop_s (honored in live mode and when --drop-ms is passed). */
		int ok0 = 1, ok1 = has_j2;

		if (p->cfg.drop_s < 1e8) {
			int64_t newest = atomic_load(&p->newest_sample);

			if ((double)(newest - j.b.last) / p->cfg.fs > p->cfg.drop_s) {
				atomic_fetch_add(&p->bursts_dropped, 1);
				if (j.b.channel >= 0 && j.b.channel < ESB_NCHAN)
					atomic_fetch_add_explicit(&p->ch_dropped[j.b.channel], 1, memory_order_relaxed);
				ok0 = 0;
			}
			if (ok1 && (double)(newest - j2.b.last) / p->cfg.fs > p->cfg.drop_s) {
				atomic_fetch_add(&p->bursts_dropped, 1);
				if (j2.b.channel >= 0 && j2.b.channel < ESB_NCHAN)
					atomic_fetch_add_explicit(&p->ch_dropped[j2.b.channel], 1, memory_order_relaxed);
				ok1 = 0;
			}
		}
		if (ok0 && ok1)
			process_job_pair(w, &j, &j2);
		else if (ok0)
			process_job(w, &j);
		else if (ok1)
			process_job(w, &j2);
		atomic_store_explicit(&w->inflight_first, INT64_MAX, memory_order_release);
		if (atomic_load_explicit(&p->reorder_count, memory_order_relaxed) > 0)
			flush_reorder(p, 0);
	}
	return NULL;
}

/* Non-productive / dead_ch throttling decision (live mode only):
 * - When workers have idle headroom (q_tot < 4), NEVER drop bursts (eliminates the old
 *   75-97% dead_ch starvation trap on intermittent/weak channels).
 * - Under light/moderate load (q_tot < 24), active narrowband bursts (>= 0.5 ms) on dead_ch
 *   probe 1-in-2 (mask=1), while short clutter (< 0.5 ms) probes 1-in-4 (q_tot < 16) or
 *   1-in-16 (q_tot >= 16), protecting workers from Wi-Fi/BLE floods without locking out weak links. */
int esb_pipe_unprod_drop(int dead_ch, int active_nb, int q_tot, uint64_t cb, unsigned int *mask_out)
{
	unsigned int dead_mask = (active_nb && q_tot < 24) ? 1u
				 : (q_tot < 16 ? 3u : (active_nb ? 7u : 15u));
	unsigned int mask = dead_ch ? dead_mask : (active_nb ? 1u : 7u);

	if (mask_out)
		*mask_out = dead_mask;
	if (dead_ch && q_tot >= 4 && (cb & dead_mask) != 0)
		return 1;
	if (q_tot >= 16 && cb >= 8 && (cb & mask) != 0)
		return 1;
	return 0;
}

static void on_burst(void *ctx, const struct esb_burst *b)
{
	struct esb_pipe *p = ctx;
	float dc_i = 0.0f, dc_q = 0.0f, dc1_i = 0.0f, dc1_q = 0.0f;

	esb_detect_dc2(p->det, &dc_i, &dc_q, &dc1_i, &dc1_q);
	atomic_fetch_add(&p->bursts, 1);
	if (b->channel >= 0 && b->channel < ESB_NCHAN)
		atomic_fetch_add_explicit(&p->ch_bursts[b->channel], 1, memory_order_relaxed);

	int productive = 0, high_yield = 0, med_yield = 0, dead_ch = 0, ch_hot = 0;
	uint64_t cb = 0;

	if (b->channel >= 0 && b->channel < ESB_NCHAN) {
		int c = b->channel;
		int64_t win = (int64_t)llround(45.0 * p->cfg.fs);
		int64_t hot_win = (int64_t)llround(0.25 * p->cfg.fs);
		int64_t unconf_win = (int64_t)llround(5.0 * p->cfg.fs);
		int64_t lp = atomic_load_explicit(&p->ch_last_pkt[c], memory_order_relaxed);
		int64_t lu = atomic_load_explicit(&p->ch_last_unconf[c], memory_order_relaxed);
		/* Track demodulated (non-dropped) bursts in ch_win_bursts so dropped probe bursts
		 * never poison the yield ratio and trap newly hopped FHSS channels in dead_ch! */
		uint32_t wb = atomic_load_explicit(&p->ch_win_bursts[c], memory_order_relaxed);
		uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[c], memory_order_relaxed);
		int unconf_recent = (lu > 0 && b->last - lu <= unconf_win);

		cb = atomic_load_explicit(&p->ch_bursts[c], memory_order_relaxed);
		productive = (p->cfg.drop_s < 1e8) && (lp > 0) && (b->last - lp <= win) && (wb < 50 || wp * 50u >= wb);
		high_yield = (wb < 8 || wp >= wb * 2);
		med_yield = (wb < 8 || wp * 2 >= wb);
		dead_ch = (!productive && !unconf_recent && wb >= 16 && wp * 50u < wb);
		ch_hot = (lp > 0 && b->last - lp <= hot_win);
	}

	pthread_mutex_lock(&p->q_lock);
	if (productive) {
		int64_t dur = b->last - b->first;
		int is_tiny = (double)dur < 0.00035 * p->cfg.fs;
		int is_short = (double)dur < 0.0010 * p->cfg.fs;
		int ch_q = (b->channel >= 0 && b->channel < ESB_NCHAN) ? p->q_hi_ch_cnt[b->channel] : 0;
		/* Yield-weighted per-channel fairness cap in q_hi: only engage shedding when q_hi
		 * actually builds sustained backlog (>= 32 bursts, ~120 ms vs 664 ms ring depth) so
		 * bursty FHSS dwells drain at ~0% drop whenever workers have headroom. */
		int tiny_q = high_yield ? 8 : (med_yield ? 4 : 2);
		int fair_q = high_yield ? 24 : (med_yield ? 10 : 3);

		/* Protect sustained multi-packet video bursts from tiny (< 350 us) ACK/noise
		 * splinters under queue pressure, but NEVER shed bursts when q_hi is shallow. */
		if (p->cfg.drop_s < 1e8 && p->q_hi_count >= 32 && ch_q >= tiny_q &&
		    ((is_tiny && (ch_q >= tiny_q + 4 || (cb & 3u) != 0)) ||
		     (high_yield && !ch_hot && is_short && (cb & 3u) != 0) ||
		     (!med_yield && is_short && (cb & 3u) != 0))) {
			atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
			if (b->channel >= 0 && b->channel < ESB_NCHAN)
				atomic_fetch_add_explicit(&p->ch_dropped[b->channel], 1, memory_order_relaxed);
			pthread_mutex_unlock(&p->q_lock);
			return;
		}
		/* Tight per-channel fairness cap under sustained backlog: keeps queue depth shallow
		 * so bursts stay fresh inside the dual-RX ring and one channel cannot starve others. */
		if (p->cfg.drop_s < 1e8 && p->q_hi_count >= 32 && ch_q >= fair_q) {
			atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
			atomic_fetch_add_explicit(&p->ch_dropped[b->channel], 1, memory_order_relaxed);
			pthread_mutex_unlock(&p->q_lock);
			return;
		}
		if (p->q_hi_count >= BURST_QUEUE) {
			int dch = p->q_hi[p->q_hi_head].b.channel;

			p->q_hi_head = (p->q_hi_head + 1) % BURST_QUEUE;
			p->q_hi_count--;
			if (dch >= 0 && dch < ESB_NCHAN && p->q_hi_ch_cnt[dch] > 0)
				p->q_hi_ch_cnt[dch]--;
			atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
			if (dch >= 0 && dch < ESB_NCHAN)
				atomic_fetch_add_explicit(&p->ch_dropped[dch], 1, memory_order_relaxed);
		}
		p->q_hi[p->q_hi_tail] = (struct job){ .b = *b, .dc_i = dc_i, .dc_q = dc_q, .dc1_i = dc1_i, .dc1_q = dc1_q };
		p->q_hi_tail = (p->q_hi_tail + 1) % BURST_QUEUE;
		p->q_hi_count++;
		if (b->channel >= 0 && b->channel < ESB_NCHAN) {
			p->q_hi_ch_cnt[b->channel]++;
			uint32_t wb = atomic_fetch_add_explicit(&p->ch_win_bursts[b->channel], 1, memory_order_relaxed) + 1;
			if (wb >= 128) {
				uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[b->channel], memory_order_relaxed);
				atomic_store_explicit(&p->ch_win_bursts[b->channel], wb >> 1, memory_order_relaxed);
				atomic_store_explicit(&p->ch_win_pkts[b->channel], wp >> 1, memory_order_relaxed);
			}
		}
	} else {
		/* Live-mode adaptive scheduling of non-productive / discovery channels:
		 * - Active narrowband bursts (>= 0.5 ms) on fresh/quiet channels promote at >= +9 dB
		 *   (8x floor) and short bursts at >= +12 dB (16x floor) into q_hi (<= 2/ch, < 24 tot).
		 * - Zero-yield channels (dead_ch: >= 16 demodulated bursts with < 2% yield and no
		 *   recent unconfirmed CRC-16 hit) are NEVER throttled when workers are idle (q_tot < 4)
		 *   and probe 1-in-2 on >= 0.5 ms bursts under moderate load (q_tot < 24). */
		int active_nb = (double)(b->last - b->first) >= 0.0005 * p->cfg.fs;
		int q_tot = p->q_lo_count + p->q_hi_count;
		unsigned int dead_mask = 1u;

		if (p->cfg.drop_s < 1e8 &&
		    esb_pipe_unprod_drop(dead_ch, active_nb, q_tot, cb, &dead_mask)) {
			atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
			if (b->channel >= 0 && b->channel < ESB_NCHAN)
				atomic_fetch_add_explicit(&p->ch_dropped[b->channel], 1, memory_order_relaxed);
			pthread_mutex_unlock(&p->q_lock);
			return;
		}
		if (b->channel >= 0 && b->channel < ESB_NCHAN) {
			uint32_t wb = atomic_fetch_add_explicit(&p->ch_win_bursts[b->channel], 1, memory_order_relaxed) + 1;
			if (wb >= 128) {
				uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[b->channel], memory_order_relaxed);
				atomic_store_explicit(&p->ch_win_bursts[b->channel], wb >> 1, memory_order_relaxed);
				atomic_store_explicit(&p->ch_win_pkts[b->channel], wp >> 1, memory_order_relaxed);
			}
		}
		/* Cap non-productive promotion into q_hi (<= 2 queued per channel, total < 24) so a fresh
		 * FHSS hop still locks on its first burst while noisy Wi-Fi/BLE channels cannot flood q_hi. */
		int ch_q = (b->channel >= 0 && b->channel < ESB_NCHAN) ? p->q_hi_ch_cnt[b->channel] : 0;
		int hi_lim = dead_ch ? 12 : 24;

		if (p->cfg.drop_s < 1e8 && (!dead_ch || (cb & dead_mask) == 0) &&
		    p->q_hi_count < hi_lim && ch_q < 2 &&
		    b->floor > 0.0f && b->power >= (active_nb ? 8.0f : 16.0f) * b->floor) {
			p->q_hi[p->q_hi_tail] = (struct job){ .b = *b, .dc_i = dc_i, .dc_q = dc_q, .dc1_i = dc1_i, .dc1_q = dc1_q };
			p->q_hi_tail = (p->q_hi_tail + 1) % BURST_QUEUE;
			p->q_hi_count++;
			if (b->channel >= 0 && b->channel < ESB_NCHAN)
				p->q_hi_ch_cnt[b->channel]++;
			atomic_store_explicit(&p->q_depth, p->q_hi_count + p->q_lo_count, memory_order_relaxed);
			pthread_cond_signal(&p->q_cv);
			pthread_mutex_unlock(&p->q_lock);
			return;
		}
		if (p->q_lo_count >= BURST_QUEUE) {
			int dch = p->q_lo[p->q_lo_head].b.channel;

			p->q_lo_head = (p->q_lo_head + 1) % BURST_QUEUE;
			p->q_lo_count--;
			atomic_fetch_add_explicit(&p->bursts_dropped, 1, memory_order_relaxed);
			if (dch >= 0 && dch < ESB_NCHAN)
				atomic_fetch_add_explicit(&p->ch_dropped[dch], 1, memory_order_relaxed);
		}
		p->q_lo[p->q_lo_tail] = (struct job){ .b = *b, .dc_i = dc_i, .dc_q = dc_q, .dc1_i = dc1_i, .dc1_q = dc1_q };
		p->q_lo_tail = (p->q_lo_tail + 1) % BURST_QUEUE;
		p->q_lo_count++;
	}
	atomic_store_explicit(&p->q_depth, p->q_hi_count + p->q_lo_count, memory_order_relaxed);
	pthread_cond_signal(&p->q_cv);
	pthread_mutex_unlock(&p->q_lock);
}

/* Adaptive Hop-Follow + Periodic/Instant-Chase Discovery state machine:
 * - Tracks every channel with a confirmed CRC-16 packet in the last 45 s (and publishes
 *   confirmed channels to esb_detect_set_tracked() even when --no-follow is active).
 * - Retains low-yield weak channels down to 2% yield (>= 50 bursts before eviction).
 * - Focuses the detector & workers onto tracked channels (~94% of airtime, 0 clutter) with
 *   periodic 250 ms full-band discovery windows and instant hop-chase on silence > 180 ms. */
static void follow_tick(struct esb_pipe *p, int64_t newest)
{
	const int64_t keep_samp = (int64_t)llround(45.0 * p->cfg.fs);
	const int64_t hot_samp = (int64_t)llround(2.0 * p->cfg.fs);
	const int64_t silence_samp = (int64_t)llround(0.18 * p->cfg.fs);
	const int64_t scan_period = (int64_t)llround(4.0 * p->cfg.fs);
	const int64_t scan_dur = (int64_t)llround(0.25 * p->cfg.fs);
	const int64_t chase_dur = (int64_t)llround(0.25 * p->cfg.fs);
	const int64_t chase_cool = (int64_t)llround(2.5 * p->cfg.fs);

	uint64_t lo = 0, hi = 0;
	int n_trk = 0;
	int need_chase = 0;

	for (int c = 0; c < ESB_NCHAN; c++) {
		int64_t lp = atomic_load_explicit(&p->ch_last_pkt[c], memory_order_relaxed);

		if (lp <= 0 || newest - lp > keep_samp)
			continue;
		/* Exclude only extreme < 2% yield clutter channels after >= 50 bursts so weak
		 * intermittent links stay tracked in follow_set and detector skirt-bypass. */
		uint32_t wb = atomic_load_explicit(&p->ch_win_bursts[c], memory_order_relaxed);
		uint32_t wp = atomic_load_explicit(&p->ch_win_pkts[c], memory_order_relaxed);

		if (wb >= 50 && wp * 50u < wb)
			continue;
		if (c < 64)
			lo |= 1ull << c;
		else
			hi |= 1ull << (c - 64);
		n_trk++;

		int64_t age = newest - lp;

		/* Trigger instant hop-chase when an active stream (>= 10 window pkts, >= 10% yield)
		 * suddenly goes silent for > 180 ms. */
		if (wp >= 10 && (wb < 20 || wp * 10u >= wb) &&
		    age > silence_samp && age <= hot_samp && p->follow_chased_pkt[c] != lp) {
			p->follow_chased_pkt[c] = lp;
			need_chase = 1;
		}
	}

	esb_detect_set_tracked(p->det, lo, hi);
	if (!p->cfg.follow || p->cfg.drop_s >= 1e8)
		return;

	int new_ch = ((lo & ~p->follow_lo) != 0) || ((hi & ~p->follow_hi) != 0);

	p->follow_lo = lo;
	p->follow_hi = hi;
	atomic_store_explicit(&p->tracked_channels, n_trk, memory_order_relaxed);

	if (n_trk == 0) {
		esb_detect_set_focus(p->det, 0, 0);
		atomic_store_explicit(&p->tracking, 0, memory_order_relaxed);
		p->follow_in_chase = 0;
		return;
	}
	if (p->follow_next_scan == 0)
		p->follow_next_scan = newest + scan_period;

	if (new_ch && p->follow_in_chase) {
		/* New hop channel just locked — keep discovery open 80 ms for sibling hops, then re-lock. */
		int64_t soon = newest + (int64_t)llround(0.08 * p->cfg.fs);

		if (p->follow_scan_until > soon)
			p->follow_scan_until = soon;
		p->follow_in_chase = 0;
	}
	if (need_chase && newest >= p->follow_scan_until && newest - p->follow_last_chase >= chase_cool) {
		p->follow_scan_until = newest + chase_dur;
		p->follow_last_chase = newest;
		p->follow_in_chase = 1;
	}
	if (newest < p->follow_scan_until) {
		esb_detect_set_focus(p->det, 0, 0);
		atomic_store_explicit(&p->tracking, 0, memory_order_relaxed);
		return;
	}
	if (newest >= p->follow_next_scan) {
		p->follow_scan_until = newest + scan_dur;
		p->follow_next_scan = newest + scan_period;
		p->follow_in_chase = 0;
		esb_detect_set_focus(p->det, 0, 0);
		atomic_store_explicit(&p->tracking, 0, memory_order_relaxed);
		return;
	}
	p->follow_in_chase = 0;
	esb_detect_set_focus(p->det, lo, hi);
	atomic_store_explicit(&p->tracking, 1, memory_order_relaxed);
}

static void *detector_main(void *arg)
{
	struct esb_pipe *p = arg;
	const struct timespec nap = { .tv_nsec = 200000 };
	const uint32_t n_slices = p->view.n_slices;
	const uint64_t slice_samples = (uint64_t)esb_ring_slice_samples(&p->view);
	const int pf_bytes = p->view.dual_rx ? 2048 : 1024;
	uint64_t stride = (uint64_t)esb_detect_stride(p->det);
	uint64_t seq = p->start_seq;
	uint64_t last_expire = 0;
	uint32_t seen_lo_gen = atomic_load_explicit(&p->lo_gen, memory_order_acquire);

	if (stride < 1)
		stride = 1;
	if (stride > 1 && (seq % stride) != 0)
		seq += stride - (seq % stride);

	exclude_pump_cpu(p->cfg.pump_cpu);
	setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), -10);
	for (;;) {
		if (atomic_load_explicit(&p->quit, memory_order_relaxed))
			break;
		uint32_t cur_lo_gen = atomic_load_explicit(&p->lo_gen, memory_order_acquire);

		if (cur_lo_gen != seen_lo_gen) {
			pthread_mutex_lock(&p->meta_lock);
			double new_lo = p->pending_lo_hz;
			int cmin = p->pending_ch_min, cmax = p->pending_ch_max, cstr = p->pending_ch_strict;
			uint64_t after_seq = p->pending_after_seq;
			pthread_mutex_unlock(&p->meta_lock);
			seen_lo_gen = cur_lo_gen;
			esb_detect_set_lo(p->det, new_lo, cmin, cmax, cstr);
			if (stride > 1 && (after_seq % stride) != 0)
				after_seq += stride - (after_seq % stride);
			if (after_seq > seq)
				seq = after_seq;
		}
		uint64_t upto = atomic_load_explicit(&p->drain_upto, memory_order_acquire);

		if (upto && seq >= upto)
			break;

		uint64_t done = esb_ring_completed(&p->view);

		if (upto && done > upto)
			done = upto;
		if (seq >= done) {
			if (p->view.final)
				break;
			nanosleep(&nap, NULL);
			continue;
		}
		uint64_t batch_end = done - seq > 16 * stride ? seq + 16 * stride : done;

		while (seq < batch_end && !atomic_load_explicit(&p->quit, memory_order_relaxed)) {
			if (atomic_load_explicit(&p->lo_gen, memory_order_acquire) != seen_lo_gen)
				break;
			if (seq + stride < batch_end && n_slices > 0) {
				const uint8_t *nxt = p->view.slices +
						     ((seq + stride) % n_slices) * (uint64_t)ESB_SLICE_BYTES;

				for (int pf = 0; pf < pf_bytes; pf += 64)
					__builtin_prefetch(nxt + pf, 0, 0);
			}
			const uint32_t *words = esb_ring_slice(&p->view, seq);

			if (!words) {
				uint64_t done_now = esb_ring_completed(&p->view);
				uint64_t keep = p->view.n_slices > p->view.slots + 64
							? (uint64_t)(p->view.n_slices - p->view.slots - 64)
							: 0;
				/* If lapped, jump to the fresh head of the ring (full ring headroom for workers)
				 * rather than the expiring tail; if just a single corrupt slice, skip only it. */
				uint64_t jump = (done_now > seq && done_now - seq > keep)
							? (done_now > 8 ? done_now - 8 : done_now)
							: seq + stride;

				if (stride > 1 && (jump % stride) != 0)
					jump -= jump % stride;
				if (jump <= seq)
					jump = seq + stride;
				atomic_fetch_add_explicit(&p->slices_lost, jump - seq, memory_order_relaxed);
				seq = jump;
				esb_detect_reset(p->det);
				break;
			}
			esb_detect_slice(p->det, seq, words);
			atomic_fetch_add_explicit(&p->slices, stride, memory_order_relaxed);
			int64_t newest = (int64_t)((seq + stride) * slice_samples);

			atomic_store_explicit(&p->newest_sample, newest, memory_order_relaxed);
			if ((seq & 255u) < stride && atomic_load_explicit(&p->reorder_count, memory_order_relaxed) > 0)
				flush_reorder(p, 0);
			if ((!p->top_floor_ready && (seq & 63u) < stride) || (seq & 1023u) < stride) {
				follow_tick(p, newest);
				pthread_mutex_lock(&p->meta_lock);
				p->pub_tracking = atomic_load_explicit(&p->tracking, memory_order_relaxed);
				p->pub_follow_lo = p->follow_lo;
				p->pub_follow_hi = p->follow_hi;
				if (gain_at_locked(p, newest) == 0.0f) {
					int got_any = 0;

					for (int c = 0; c < ESB_NCHAN; c++) {
						float fl = esb_detect_floor(p->det, c);

						if (fl > 0.0f) {
							p->top_floor[c] = fl;
							got_any = 1;
						}
					}
					if (got_any)
						p->top_floor_ready = 1;
				}
				pthread_mutex_unlock(&p->meta_lock);
			}
			seq += stride;

			if (!p->view.final && (seq & 0x3fffu) < stride) {
				uint64_t t_ns = esb_pipe_time_ns(p, newest);

				if (t_ns < last_expire || t_ns > last_expire + 1000000000ull) {
					esb_track_expire(p->trk, t_ns);
					last_expire = t_ns;
				}
			}
		}
	}
	/* Flush any bursts still open at end of replay (unless aborting immediately). */
	if (!atomic_load_explicit(&p->quit, memory_order_relaxed))
		esb_detect_slice(p->det, 0, NULL);
	else
		esb_detect_reset(p->det);
	return NULL;
}

static void halt_workers(struct esb_pipe *p)
{
	pthread_mutex_lock(&p->q_lock);
	atomic_store_explicit(&p->quit, 1, memory_order_release);
	pthread_cond_broadcast(&p->q_cv);
	pthread_mutex_unlock(&p->q_lock);

	if (p->det_created) {
		pthread_join(p->det_thread, NULL);
		p->det_created = 0;
	}
	for (int i = 0; i < p->cfg.workers; i++) {
		if (p->workers[i].created) {
			pthread_join(p->workers[i].thread, NULL);
			p->workers[i].created = 0;
		}
	}
	flush_reorder(p, 1);
	p->running = 0;
}

struct esb_pipe *esb_pipe_new(const struct esb_pipe_cfg *cfg, const struct esb_ring_view *view,
			      esb_pcap_fn on_pcap, esb_event_fn on_event, void *ctx)
{
	struct esb_pipe *p = calloc(1, sizeof(*p));

	if (!p || !cfg || !view) {
		free(p);
		return NULL;
	}
	p->cfg = *cfg;
	if (p->cfg.workers < 1)
		p->cfg.workers = 1;
	if (p->cfg.workers > WORKER_MAX)
		p->cfg.workers = WORKER_MAX;
	if (!p->cfg.rate_mask)
		p->cfg.rate_mask = ESB_RATE_MASK_ALL;
	p->view = *view;
	p->on_pcap = on_pcap;
	p->on_event = on_event;
	p->cb_ctx = ctx;

	atomic_store(&p->include_payload, cfg->include_payload ? 1 : 0);
	atomic_store(&p->try_xn297, cfg->scan.try_xn297 ? 1 : 0);
	atomic_store(&p->try_legacy, cfg->scan.try_legacy ? 1 : 0);
	atomic_store(&p->try_crc8, cfg->scan.crc8 ? 1 : 0);
	atomic_store(&p->emit_events, 1);

	struct esb_detect_cfg dcfg = {
		.fs = cfg->fs,
		.lo_hz = cfg->lo_hz,
		.open_db = cfg->open_db > 0.0f ? cfg->open_db : 10.0f,
		.strong_db = cfg->strong_db > 0.0f ? cfg->strong_db : 14.0f,
		.max_us = cfg->max_burst_us > 0.0 ? cfg->max_burst_us : 3200.0,
		.dual_rx = view->dual_rx ? 1 : 0,
		.band_ch_min = cfg->band_ch_min,
		.band_ch_max = cfg->band_ch_max,
		.band_ch_strict = cfg->band_ch_strict,
	};

	pthread_mutex_init(&p->q_lock, NULL);
	pthread_cond_init(&p->q_cv, NULL);
	pthread_mutex_init(&p->dedup_lock, NULL);
	pthread_mutex_init(&p->out_lock, NULL);
	pthread_mutex_init(&p->meta_lock, NULL);

	p->reorder = calloc(REORDER_MAX, sizeof(*p->reorder));
	memcpy(dcfg.chan_mask, cfg->chan_mask, sizeof(dcfg.chan_mask));
	p->det = esb_detect_new(&dcfg, on_burst, p);
	struct esb_track_cfg tcfg = cfg->track;

	tcfg.keep_payload = cfg->include_payload ? 1 : 0;
	p->trk = esb_track_new(&tcfg);
	if (!p->reorder || !p->det || !p->trk)
		goto fail;

	for (int i = 0; i < p->cfg.workers; i++) {
		struct worker *w = &p->workers[i];

		w->p = p;
		atomic_store_explicit(&w->inflight_first, INT64_MAX, memory_order_relaxed);
		w->ddc = esb_ddc_new(&p->view, p->cfg.fs, p->cfg.lo_hz);
		w->iq = malloc(WORKER_MAX_OUT * sizeof(*w->iq));
		w->iq2 = malloc(WORKER_MAX_OUT * sizeof(*w->iq2));
		w->iq_filt = malloc(WORKER_MAX_OUT * sizeof(*w->iq_filt));
		w->freq = malloc(WORKER_MAX_OUT * sizeof(*w->freq));
		w->pwr = malloc(WORKER_MAX_OUT * sizeof(*w->pwr));
		w->freq_filt = malloc(WORKER_MAX_OUT * sizeof(*w->freq_filt));
		w->pwr_filt = malloc(WORKER_MAX_OUT * sizeof(*w->pwr_filt));
		w->bits = malloc(WORKER_MAX_BITS);
		w->llr = malloc(WORKER_MAX_BITS * sizeof(*w->llr));
		if (!w->ddc || !w->iq || !w->iq2 || !w->iq_filt || !w->freq || !w->pwr ||
		    !w->freq_filt || !w->pwr_filt || !w->bits || !w->llr)
			goto fail;
	}
	return p;

fail:
	esb_pipe_free(p);
	return NULL;
}

void esb_pipe_free(struct esb_pipe *p)
{
	if (!p)
		return;
	if (p->running)
		esb_pipe_stop(p);
	for (int i = 0; i < WORKER_MAX; i++) {
		esb_ddc_free(p->workers[i].ddc);
		free(p->workers[i].iq);
		free(p->workers[i].iq2);
		free(p->workers[i].iq_filt);
		free(p->workers[i].freq);
		free(p->workers[i].pwr);
		free(p->workers[i].freq_filt);
		free(p->workers[i].pwr_filt);
		free(p->workers[i].bits);
		free(p->workers[i].llr);
	}
	esb_detect_free(p->det);
	esb_track_free(p->trk);
	if (p->reorder) {
		for (int i = 0; i < p->reorder_n; i++)
			free(p->reorder[i].json);
		free(p->reorder);
	}
	pthread_mutex_destroy(&p->q_lock);
	pthread_cond_destroy(&p->q_cv);
	pthread_mutex_destroy(&p->dedup_lock);
	pthread_mutex_destroy(&p->out_lock);
	pthread_mutex_destroy(&p->meta_lock);
	free(p);
}

int esb_pipe_start(struct esb_pipe *p, uint64_t from_seq, uint64_t epoch_ns)
{
	if (!p || p->running)
		return -1;

	pthread_mutex_lock(&p->q_lock);
	p->q_hi_head = p->q_hi_tail = p->q_hi_count = 0;
	memset(p->q_hi_ch_cnt, 0, sizeof(p->q_hi_ch_cnt));
	p->q_lo_head = p->q_lo_tail = p->q_lo_count = 0;
	atomic_store_explicit(&p->q_depth, 0, memory_order_relaxed);
	atomic_store_explicit(&p->quit, 0, memory_order_release);
	p->draining = 0;
	p->start_seq = from_seq;
	atomic_store_explicit(&p->drain_upto, 0, memory_order_release);
	pthread_mutex_unlock(&p->q_lock);

	pthread_mutex_lock(&p->out_lock);
	for (int i = 0; i < p->reorder_n; i++)
		free(p->reorder[i].json);
	p->reorder_n = 0;
	p->last_emit_ns = 0;
	atomic_store_explicit(&p->reorder_count, 0, memory_order_relaxed);
	pthread_mutex_unlock(&p->out_lock);

	for (int c = 0; c < ESB_NCHAN; c++) {
		atomic_store_explicit(&p->ch_win_bursts[c], 0, memory_order_relaxed);
		atomic_store_explicit(&p->ch_win_pkts[c], 0, memory_order_relaxed);
		atomic_store_explicit(&p->ch_last_pkt[c], INT64_MIN / 2, memory_order_relaxed);
		atomic_store_explicit(&p->ch_last_unconf[c], INT64_MIN / 2, memory_order_relaxed);
		atomic_store_explicit(&p->ch_last_2m[c], INT64_MIN / 2, memory_order_relaxed);
		atomic_store_explicit(&p->ch_last_slow[c], INT64_MIN / 2, memory_order_relaxed);
		p->follow_chased_pkt[c] = 0;
	}
	atomic_store_explicit(&p->tracking, 0, memory_order_relaxed);
	atomic_store_explicit(&p->tracked_channels, 0, memory_order_relaxed);
	p->follow_next_scan = 0;
	p->follow_scan_until = 0;
	p->follow_last_chase = INT64_MIN / 2;
	p->follow_in_chase = 0;
	p->follow_lo = 0;
	p->follow_hi = 0;
	esb_detect_set_focus(p->det, 0, 0);
	esb_detect_set_tracked(p->det, 0, 0);
	for (int i = 0; i < p->cfg.workers; i++)
		atomic_store_explicit(&p->workers[i].inflight_first, INT64_MAX, memory_order_relaxed);

	pthread_mutex_lock(&p->meta_lock);
	p->clock_set = 0;
	p->clock = (struct gps_clock){ 0 };
	p->top_floor_ready = 0;
	p->pub_tracking = 0;
	p->pub_follow_lo = 0;
	p->pub_follow_hi = 0;
	p->epoch_ns = epoch_ns;
	p->epoch_sample = (int64_t)(from_seq * (uint64_t)esb_ring_slice_samples(&p->view));
	pthread_mutex_unlock(&p->meta_lock);

	esb_detect_reset(p->det);

	pthread_attr_t attr;

	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, THREAD_STACK_BYTES);
	for (int i = 0; i < p->cfg.workers; i++) {
		if (pthread_create(&p->workers[i].thread, &attr, worker_main, &p->workers[i])) {
			pthread_attr_destroy(&attr);
			halt_workers(p);
			return -1;
		}
		p->workers[i].created = 1;
	}
	if (pthread_create(&p->det_thread, &attr, detector_main, p)) {
		pthread_attr_destroy(&attr);
		halt_workers(p);
		return -1;
	}
	pthread_attr_destroy(&attr);
	p->det_created = 1;
	p->running = 1;
	return 0;
}

void esb_pipe_stop(struct esb_pipe *p)
{
	if (!p || !p->running)
		return;
	halt_workers(p);
	pthread_mutex_lock(&p->meta_lock);
	p->n_gains = 0;
	pthread_mutex_unlock(&p->meta_lock);
}

void esb_pipe_drain(struct esb_pipe *p, uint64_t upto_seq)
{
	if (!p || !p->running)
		return;
	atomic_store_explicit(&p->drain_upto, upto_seq, memory_order_release);

	if (p->det_created) {
		pthread_join(p->det_thread, NULL);
		p->det_created = 0;
	}
	pthread_mutex_lock(&p->q_lock);
	p->draining = 1;
	pthread_cond_broadcast(&p->q_cv);
	pthread_mutex_unlock(&p->q_lock);

	for (int i = 0; i < p->cfg.workers; i++) {
		if (p->workers[i].created) {
			pthread_join(p->workers[i].thread, NULL);
			p->workers[i].created = 0;
		}
	}
	flush_reorder(p, 1);
	p->running = 0;
}

void esb_pipe_stats(struct esb_pipe *p, struct esb_pipe_stats *out)
{
	memset(out, 0, sizeof(*out));
	if (!p)
		return;
	out->slices = atomic_load(&p->slices);
	out->slices_lost = atomic_load(&p->slices_lost);
	out->bursts = atomic_load(&p->bursts);
	out->bursts_dropped = atomic_load(&p->bursts_dropped);
	out->bursts_lapped = atomic_load(&p->bursts_lapped);
	out->images = esb_detect_images(p->det);
	out->packets = atomic_load(&p->packets);
	out->packets_confirmed = atomic_load(&p->packets_confirmed);
	out->duplicates = atomic_load(&p->duplicates);
	out->chase1_repaired = atomic_load_explicit(&p->chase1_repaired, memory_order_relaxed);
	out->chase2_repaired = atomic_load_explicit(&p->chase2_repaired, memory_order_relaxed);
	out->chase3_repaired = atomic_load_explicit(&p->chase3_repaired, memory_order_relaxed);
	out->preamble_rescued = atomic_load_explicit(&p->preamble_rescued, memory_order_relaxed);
	out->focus_target_hits = atomic_load_explicit(&p->focus_target_hits, memory_order_relaxed);
	out->located = atomic_load(&p->located);
	out->clock_sets = atomic_load(&p->clock_sets);

	uint64_t conv = 0;

	for (int i = 0; i < p->cfg.workers; i++)
		if (p->workers[i].ddc)
			conv += (uint64_t)esb_ddc_converted(p->workers[i].ddc);
	out->converted = conv;

	pthread_mutex_lock(&p->q_lock);
	out->queued = p->q_hi_count + p->q_lo_count;
	pthread_mutex_unlock(&p->q_lock);
	out->tracking = atomic_load_explicit(&p->tracking, memory_order_relaxed);
	out->tracked_channels = atomic_load_explicit(&p->tracked_channels, memory_order_relaxed);
	out->ddc_fast = atomic_load_explicit(&p->ddc_fast, memory_order_relaxed);
	out->ddc_mrc = atomic_load_explicit(&p->ddc_mrc, memory_order_relaxed);
	out->ddc_batched = atomic_load_explicit(&p->ddc_batched, memory_order_relaxed);
	out->irc_attempts = atomic_load_explicit(&p->irc_attempts, memory_order_relaxed);
	out->irc_recovered = atomic_load_explicit(&p->irc_recovered, memory_order_relaxed);
	out->mmse_irc_used = atomic_load_explicit(&p->mmse_irc_used, memory_order_relaxed);
	out->sic_attempts = atomic_load_explicit(&p->sic_attempts, memory_order_relaxed);
	out->sic_recovered = atomic_load_explicit(&p->sic_recovered, memory_order_relaxed);
	out->mlse_attempts = atomic_load_explicit(&p->mlse_attempts, memory_order_relaxed);
	out->mlse_recovered = atomic_load_explicit(&p->mlse_recovered, memory_order_relaxed);

	esb_track_counts(p->trk, &out->devices_total, &out->devices_confirmed);
	for (int c = 0; c < ESB_NCHAN; c++) {
		out->floor_dbfs[c] = (float)pwr_to_dbfs((double)esb_detect_floor(p->det, c));
		out->ch_bursts[c] = atomic_load_explicit(&p->ch_bursts[c], memory_order_relaxed);
		out->ch_dropped[c] = atomic_load_explicit(&p->ch_dropped[c], memory_order_relaxed);
		out->ch_packets[c] = atomic_load_explicit(&p->ch_packets[c], memory_order_relaxed);
	}
}

int esb_pipe_take_peak(struct esb_pipe *p)
{
	return p && p->det ? esb_detect_take_peak(p->det) : 0;
}

int esb_pipe_take_clips(struct esb_pipe *p)
{
	return p && p->det ? esb_detect_take_clips(p->det) : 0;
}

int esb_pipe_take_oob_clips(struct esb_pipe *p)
{
	return p && p->det ? esb_detect_take_oob_clips(p->det) : 0;
}

int esb_pipe_take_hots(struct esb_pipe *p)
{
	return p && p->det ? esb_detect_take_hots(p->det) : 0;
}

void esb_pipe_take_chain_metrics(struct esb_pipe *p, int chain, int *peak, int *clips, int *hots)
{
	if (p && p->det) {
		esb_detect_take_chain_metrics(p->det, chain, peak, clips, hots);
		return;
	}
	if (peak)
		*peak = 0;
	if (clips)
		*clips = 0;
	if (hots)
		*hots = 0;
}

void esb_pipe_follow_state(struct esb_pipe *p, int *tracking, uint64_t *lo, uint64_t *hi)
{
	if (!p) {
		if (tracking)
			*tracking = 0;
		if (lo)
			*lo = 0;
		if (hi)
			*hi = 0;
		return;
	}
	pthread_mutex_lock(&p->meta_lock);
	if (tracking)
		*tracking = p->pub_tracking;
	if (lo)
		*lo = p->pub_follow_lo;
	if (hi)
		*hi = p->pub_follow_hi;
	pthread_mutex_unlock(&p->meta_lock);
}

void esb_pipe_set_lo(struct esb_pipe *p, double lo_hz, int ch_min, int ch_max, int ch_strict, uint64_t after_seq)
{
	if (!p || lo_hz <= 0.0)
		return;
	pthread_mutex_lock(&p->meta_lock);
	p->pending_lo_hz = lo_hz;
	p->pending_ch_min = ch_min;
	p->pending_ch_max = ch_max;
	p->pending_ch_strict = ch_strict;
	p->pending_after_seq = after_seq;
	/* Invalidate cached 2-RX steering vector h_S whenever LO changes! */
	p->focus_hs.valid = 0;
	pthread_mutex_unlock(&p->meta_lock);
	atomic_fetch_add_explicit(&p->rf_gen, 1, memory_order_release);
	atomic_fetch_add_explicit(&p->lo_gen, 1, memory_order_release);
}

int esb_pipe_fix(struct esb_pipe *p, int64_t at, const struct gps_fix *fix)
{
	int did_set = 0;

	if (!p || !fix)
		return 0;
	pthread_mutex_lock(&p->meta_lock);
	if (p->n_fixes < FIX_LOG) {
		p->fixes[p->n_fixes++] = (struct fix_entry){ .at = at, .fix = *fix };
	} else {
		memmove(&p->fixes[0], &p->fixes[1], (FIX_LOG - 1) * sizeof(p->fixes[0]));
		p->fixes[FIX_LOG - 1] = (struct fix_entry){ .at = at, .fix = *fix };
	}
	if (fix->utc_ns) {
		if (!p->clock_set) {
			p->epoch_ns = fix->utc_ns;
			p->epoch_sample = at;
			p->clock = (struct gps_clock){ 0 };
			p->clock_set = 1;
			did_set = 1;
			atomic_fetch_add(&p->clock_sets, 1);
		} else {
			double dt_s = (double)(at - p->epoch_sample) / p->cfg.fs;
			int64_t cur_ns = (int64_t)p->epoch_ns + (int64_t)llround(dt_s * 1e9);
			int64_t off_ns = (int64_t)fix->utc_ns - cur_ns;

			if (gps_clock_off(&p->clock, off_ns)) {
				p->epoch_ns = fix->utc_ns;
				p->epoch_sample = at;
				did_set = 1;
				atomic_fetch_add(&p->clock_sets, 1);
			}
		}
	}
	pthread_mutex_unlock(&p->meta_lock);
	return did_set;
}

int64_t esb_pipe_newest(struct esb_pipe *p)
{
	return p ? atomic_load(&p->newest_sample) : 0;
}

void esb_pipe_gain(struct esb_pipe *p, int64_t at, float less_db)
{
	if (!p)
		return;
	pthread_mutex_lock(&p->meta_lock);
	if (less_db > 0.0f && less_db != ESB_GAIN_UNKNOWN && p->det) {
		for (int c = 0; c < ESB_NCHAN; c++) {
			if (p->top_floor[c] <= 0.0f)
				p->top_floor[c] = esb_detect_floor(p->det, c);
		}
	}
	if (p->n_gains < ESB_GAINS) {
		p->gains[p->n_gains++] = (struct gain_entry){ .at = at, .less_db = less_db };
	} else {
		memmove(&p->gains[0], &p->gains[1], (ESB_GAINS - 1) * sizeof(p->gains[0]));
		p->gains[ESB_GAINS - 1] = (struct gain_entry){ .at = at, .less_db = less_db };
	}
	pthread_mutex_unlock(&p->meta_lock);
}

int esb_pipe_devices_json(struct esb_pipe *p, char *dst, size_t cap)
{
	if (!p || !p->trk) {
		struct esb_sb sb;

		esb_sb_init(&sb, dst, cap);
		esb_sb_puts(&sb, "[]");
		return (int)sb.len;
	}
	uint64_t now_ns = p->view.final ? 0 : esb_pipe_time_ns(p, esb_pipe_newest(p));

	return esb_track_json(p->trk, dst, cap, now_ns);
}

void esb_pipe_clear_devices(struct esb_pipe *p)
{
	if (p && p->trk)
		esb_track_clear(p->trk);
}

void esb_pipe_set_flags(struct esb_pipe *p, int include_payload, int try_xn297, int try_legacy, int crc8)
{
	if (!p)
		return;
	if (include_payload >= 0) {
		atomic_store(&p->include_payload, include_payload ? 1 : 0);
		esb_track_set_keep_payload(p->trk, include_payload ? 1 : 0);
	}
	if (try_xn297 >= 0)
		atomic_store(&p->try_xn297, try_xn297 ? 1 : 0);
	if (try_legacy >= 0)
		atomic_store(&p->try_legacy, try_legacy ? 1 : 0);
	if (crc8 >= 0)
		atomic_store(&p->try_crc8, crc8 ? 1 : 0);
}

void esb_pipe_set_emit_events(struct esb_pipe *p, int enable)
{
	if (p)
		atomic_store_explicit(&p->emit_events, enable ? 1 : 0, memory_order_relaxed);
}

void esb_pipe_set_focus(struct esb_pipe *p, const struct esb_focus_target *target)
{
	if (!p)
		return;
	pthread_mutex_lock(&p->meta_lock);
	if (!target || !target->active) {
		memset(&p->focus, 0, sizeof(p->focus));
		memset(&p->focus_hs, 0, sizeof(p->focus_hs));
		atomic_store_explicit(&p->focus_active, 0, memory_order_release);
	} else {
		int same = p->focus.active &&
			   p->focus.addr_len == target->addr_len &&
			   p->focus.prefix_bits == target->prefix_bits &&
			   memcmp(p->focus.addr, target->addr, (size_t)target->addr_len) == 0;

		p->focus = *target;
		if (!same)
			memset(&p->focus_hs, 0, sizeof(p->focus_hs));
		atomic_store_explicit(&p->focus_active, 1, memory_order_release);
		if (p->det && (target->ch_lo || target->ch_hi))
			esb_detect_set_tracked(p->det, target->ch_lo, target->ch_hi);
	}
	pthread_mutex_unlock(&p->meta_lock);
}

void esb_pipe_set_open_db(struct esb_pipe *p, float open_db)
{
	if (p && p->det)
		esb_detect_set_open_db(p->det, open_db);
}

int esb_pipe_focus_target_info(struct esb_pipe *p, const uint8_t *addr, int addr_len, int prefix_bits,
			       uint64_t *ch_lo, uint64_t *ch_hi, int *rate_bps,
			       enum esb_kind *kind, int *payload_len)
{
	if (!p || !p->trk)
		return 0;
	return esb_track_focus_info(p->trk, addr, addr_len, prefix_bits,
				    ch_lo, ch_hi, rate_bps, kind, payload_len);
}

void esb_pipe_copy_devices_from(struct esb_pipe *dst, struct esb_pipe *src)
{
	if (dst && src && dst->trk && src->trk)
		esb_track_clone_into(dst->trk, src->trk);
}
