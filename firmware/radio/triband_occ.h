/* SPDX-License-Identifier: MIT */
/* Tri-band background DSP occupancy scheduler in WM CRAM (firmware/radio/triband_occ.c).
 *
 * Uses DSP0 (2.4 GHz), DSP1 (5 GHz), and DSP2 (6 GHz) to publish lock-free per-band
 * occupancy and 64-bin spectrum summaries at MT7996_PROBE_TRIBAND_BASE (0x0090f100).
 * Stepped from wm_main() (idle) and stream/producer.c (via MT7996_PROBE_TRIBAND_STEP_FN).
 */
#ifndef RADIO_TRIBAND_OCC_H
#define RADIO_TRIBAND_OCC_H

#include <stdint.h>

void triband_occ_init(void);
void triband_occ_step(int ctl_busy, uint32_t stream_chunk, int streaming);
void triband_occ_settle(void);

#endif
