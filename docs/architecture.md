# Architecture

The W1700K is a Wi-Fi 7 router: an Airoha AN7581 SoC (four Cortex-A53 cores,
2 GiB DRAM, 10 GbE) with a MediaTek MT7996 radio on PCIe. The MT7996 has three
RF front ends (A-dies): an MT7976 for 2.4 GHz and two MT7977s for 5 and 6 GHz.
This project turns it into a wideband receiver that streams raw 14-bit IQ at up
to 320 Msps to a host over 10 GbE, with a browser spectrum/waterfall and live
receiver controls. The MT7996 runs only our firmware.

## Components

| Where it runs | Component | Role |
| --- | --- | --- |
| AN7581 NAND | U-Boot loader | boots the system FIT from UBI; recovery prompt |
| AN7581 | Linux kernel and root filesystem | minimal musl/BusyBox system; 10 GbE |
| AN7581 | `w1700k_sdr` kernel module | owns the MT7996: firmware download, the DRAM stream ring (with adaptive idle coalescing for 40–160 Msps local RX), the zero-copy UDP export, the firmware's command mailbox |
| AN7581 | `mt7996-*` clients | small static programs the host drives over ssh |
| AN7581 | `services/` on-unit daemons | `w1700k-hubd` (Control Hub + 5 s CPU/hardware health strip, single-origin `/svc/<id>/*` reverse proxy, runtime Config Drawer & one-click OTA confirm), `w1700k-sdrd` (Wideband SDR launcher), `w1700k-sniffd` (tri-band 802.11 Wi-Fi), `w1700k-sigwatchd` (Wi-Fi + passive EFR32 BLE + WF4 DFS/RDD + AG3352Q GNSS jamming/spoofing + `/tmp/w1700k-events.sock` cross-service fusion counter-surveillance), `w1700k-gpsd` (AG3352Q GNSS, WAAS/RTK RTCM3, 240-epoch cm/mm RTK baseline & drift scope, and opt-in continuous 3-band L1 RF waterfall SPA on `:57019`), `w1700k-elrsd` (ExpressLRS 2.4 GHz), `w1700k-esbd` (126-ch nRF24/ESB/XN297 with OOB-safe adaptive `320→160 MHz` filter, `wide|ism|oob|sweep160` band modes, `±2..4 MHz` skirt-bypass + local OS-CFAR weak-signal detector, 64-tap `fir20` `>= 72 dB` @ `±2 MHz` channelizer, and selective Blind 2-RX `w_⊥` IRC directional interference nulling), `w1700k-esb-videod` (optional native C11 ESB 4:2:0 JPEG video monitor with Selective ARQ retransmission harvesting & `2 pps` JPEG marker bypass over `unix:///tmp/esb.sock`), `w1700k-droneidd` (DJI OcuSync DroneID), `w1700k-specd` (on-unit 2.4/5/6 GHz RF Spectrum & Waterfall Analyzer on `:57022`), `w1700k-radard` (passive dual-RX 2.4/5/6 GHz Wi-Fi/OFDM CSI Micro-Doppler Radar, interactive "through-wall" room floorplan & Fresnel corridors, PC1 respiration oscilloscope `breath_wave`, and opt-in WebAudio acoustic Doppler sonar on `:57023`), and opt-in `--with-tx` `w1700k-txd` (3-band arbitrary-IQ TX SDR + embedded RV32 DSP/WM firmware); all on-unit services are native C11 and share `services/common/` (`radio`, `cal`, `gps`, `server`, `viterbi`, `kissfft`, `minmea`); see [services.md](services.md), [ag3352.md](ag3352.md), and [tx-sdr.md](tx-sdr.md) |
| MT7996 ROM patch | our hooks | firmware loading, the SYSRAM pool layout (1 MiB for capture), a start without MediaTek's DSP image |
| MT7996 DSP cores | our occupancy program | core 0 takes the spectrum of chunks of the stream and keeps account of what is in the air |
| MT7996 WM MCU | our WM | brings the radio up from cold; sets each band's LO, sample rate, filter and capture path on command; runs the stream producer |
| MT7996 WA MCU | our WA | packs its share of chunks to 28 bits per sample pair |
| Host (x86 Linux) | `w1700k` | load, configure, stream, RF control: commands to our firmware |
| Host | `w1700k-stream` | receives the export; serves the IQ stream to every consumer through shared memory, unpacked, gap-tagged, optionally corrected for the decimation's roll-off; checks the export's integrity |
| Host | `w1700k-spectrum` | FFT and web UI over the served stream; drives the unit through `w1700k serve` |
| Host | `sdr-recv` | records the served stream |
| Host | `libw1700kSupport.so` | the SoapySDR module (`host/soapy`): the served stream and the controller as a SoapySDR device |

## Bring-up

The host downloads our ROM patch, WM and WA, writes the unit's calibration
EEPROM into our WM, and sends commands; our WM does the rest:

1. **BRINGUP**, from a cold radio: what MediaTek's ROM patch does at download
   (XO, pin mux, the CONN AFE calibration pulse per band, the A-die TOP init
   by chip ID, pads and CONN switch, the A-dies' eFuse trims); the UMAC pool
   layout; the common and per-band PHY initialisation; on each A-die the RF
   init tables, the resistor calibration and the RC filter calibration; the
   FEM outputs and the crystal trim.
2. **FILTER** and **SETUP** per band: the analog filter, then everything
   MediaTek's receive-only channel set wrote, computed from the band's LO (Hz)
   and bandwidth class (the sample rate) alone (per-frequency-group A-die
   tables, PHY tables, RX front end, the D-die RX setup, the RX gain offsets),
   the synthesizer by the TUNE program, then the RX DC-offset calibration at
   that LO and filter. No channel numbers anywhere.
3. **CAPTURE** per band: the capture path (DFE capture mux, trigger block,
   clocks) and the MAC receive enable; **SELECT** points the capture engine at
   the band to stream.

About 2 s from a cold radio. Every procedure is MediaTek's, decoded against a
trace of every register access of MediaTek's firmware on a power-cycled unit,
reduced to what reception needs, and written from the register headers
(`include/hw/`). The transmit calibrations, TX power control and the TTG IQ
calibration (whose filters sit after the capture tap) are left out; the MAC's
transmit path stays disabled.

### Warm-Radio Fast Handoff

When switching between on-unit receive-only services (`sniffer`, `esb`, `elrs`,
`droneid`, `spectrum`, `radar`, `sdr`), `services/common/src/radio.c` avoids
repeating the ~2.5 s cold `RESET_MT` + firmware download + EEPROM + A-die
`BRINGUP` sequence whenever the radio is already warm and healthy:

1. **State & Firmware Verification (pre-ioctl):** Checks `/tmp/w1700k-state.json`
   (or the clean-stop companion `/tmp/w1700k-state.json.warm` written when the
   prior RX service stopped cleanly) for `loaded: true`, matching `boot_id`,
   matching SHA-256 of `/usr/share/w1700k/firmware/firmware.json`, idle
   ownership, and strictly non-TX / non-loopback RX mode.
2. **Live WM Mailbox Probe:** Verifies `MT7996_PROBE_OWN_WM_MAGIC` (`'OWWM'`),
   `WM_VERSION`, `WM_STATE_RUNNING`, locked `WM_UNLOCK == 0` (rejecting `'UNLK'`
   and `'LPBK'`), `RADIO_STATE_UP` + band readiness, idle radio/CTL queues
   (`REQ == ACK`), and advancing `WM_BEATS_AT` heartbeat via `W1700K_SDR_CTL`.
3. **Fast Reconfigure (`<200 ms`):** Runs `RATE` + `CAPTURE` + `FILTER` + `TUNE`
   per required band, then `SELECT`, `GAIN`, and `LOCKS` verification, logging
   `radio: warm handoff ok in XX ms`.
4. **Transparent Cold Fallback:** On any state/SHA/boot mismatch, TX/special
   transition, WM probe anomaly, non-zero fast-path command or unlocked synth,
   or explicit opt-out (`--cold` / `W1700K_COLD_BRINGUP=1`), the service
   invalidates the warm marker and transparently executes the exact cold
   `RESET_MT` + `DOWNLOAD` + `BRINGUP` path.

## Data path

```
 A-die (LNA, mixer, LO, analog filter)
   │ analog IQ
 MT7996 PHY ── DFE / lane mux ── ICAP0 capture engine
   │ 16-byte beats, 14-bit I/Q, ring over 1 MiB of the SYSRAM pool
 WM producer: follows the capture pointer (ICAPCR9), publishes 8 KiB chunks
   │ (WM and WA pack half the chunks to 7 KiB each: 28 bits per I/Q pair)
 MCU DMA TX0 ──PCIe──▶ host WFDMA0 RX0 (1536 descriptors)
   │
 AN7581 DRAM: one 1 GiB ring of 131,072 × 8 KiB slices, written by DMA,
   │          mapped read-only into userspace, never copied
 kernel export: one UDP datagram per slice, pages attached (zero copy),
   │            sent on the 10 GbE port at line rate
 host: w1700k-stream (8 receive threads → reorder ring → workers: unpack,
   │    optional correction) → shared ring of complex int16
   └──→ consumers: w1700k-spectrum (FFT workers → browser), sdr-recv, SoapySDR programs (host/soapy), …
```

Rates. The sample rate is twice the radio's bandwidth class (20, 40, 80 or
160 MHz): 40 to 320 Msps on every band; at 160 MHz the radio gives two 320 Msps
paths, and the stream carries one. Each class's decimation rolls off past about
60 % of Nyquist (-19 dB at 94 %), signal and noise alike, so the edges lose
level, not SNR. Band 2 also has the 320 MHz class: one 640 Msps path on its own
IP's wide datapath, of which the capture keeps every other sample ("640/2",
320 Msps): flat to about ±155 MHz, but signals 160–320 MHz from the LO fold in
at -2 to -32 dB. The other bands have no wide datapath (each A-die is wired to
its band) and deliver no data at that class; band 2 tunes 4.7–7.6 GHz, so 640/2
covers band 1's range too. Band 0 above 40 MHz is our set-up, MediaTek's 2.4 GHz tables ending there. The
LO and the analog filter are set apart from the rate, on every band.

Throughput. 320 Msps × 32 bits is 1.28 GB/s from the radio. One 10 GbE link
carries about 1.24 GB/s of payload, so half of the chunks are packed on the
MT7996 (8 KiB → 7 KiB), which puts the link at about 97 %. The 1 GiB ring
absorbs short stalls (about 0.8 s at full rate).

Adaptive stream pump coalescing (`kernel/w1700k_sdr/pump_coalesce.h`, `pump.c`,
`pci.c`). The 1536 WFDMA0 RX0 descriptors span 19.7 ms at 160 Msps and 78.6 ms
at 40 Msps. To avoid burning an entire Cortex-A53 core busy-spinning during
40–160 Msps on-unit services (`sniffer`, `esb`, `elrs`, `droneid`, `radar`),
the driver exposes a runtime-tunable module parameter `pump_coalesce_us`
(default `-1` = adaptive: `0 µs` pure poll whenever zero-copy UDP export or
`>= 320 Msps` is active, `50 µs` for 160 Msps local RX keeping descriptor fill
`< 0.5%`, `100 µs` for `<= 80 Msps` local RX; `0` = force legacy pure poll;
`1..500` = explicit cap clamped to `<= 500 µs` so fill stays `< 3%`; per-stream
override via `W1700K_SDR_STREAM_NO_COALESCE` with UAPI ABI v5 unchanged). The
pump only sleeps (`usleep_range_state(us, us + 25, TASK_INTERRUPTIBLE)`) on
empty sweeps (0 descriptors reaped) when prior sweep backlog is `< 12.5%` of
the ring and no stop/signal/CTL request is pending, and publishes live
`pump_coalesce_us` and `pump_sleeps` counters in `read(/dev/w1700k-sdr)` (also
surfaced in Hub `GET /api/diag`). Coalescing requires a kernel built with
`CONFIG_HIGH_RES_TIMERS=y` (`IS_ENABLED(CONFIG_HIGH_RES_TIMERS)`) so short
sleeps do not round up to coarse jiffy ticks; on kernels without
`CONFIG_HIGH_RES_TIMERS=y`, the driver fails safe to `0 µs` pure poll
(`pump_coalesce_us: 0`, `pump_sleeps: 0`). Rebuilding the kernel with
`CONFIG_HIGH_RES_TIMERS=y` alongside `w1700k_sdr.ko` via `uv run build.py` is
required to activate coalescing on a unit.

Slower links. The packing follows the speed the unit's egress port negotiates (capped by `export.link_mbps` / `SDR_LINK_MBPS` when a downstream switch or host NIC is slower, with link-down and unknown-speed guards preventing silent 10 GbE fallback, plus automatic piece fragmentation on non-jumbo MTU 1500 links). Every
chunk packed carries 160 Msps on 5 Gbit/s, lossless and still zero-copy. Below
what the lossless packings fit, samples are requantised to fewer bits, and
where that happens is set by what each part can do: the SoC's memory bus
carries about 1.0 GB/s of reads beside the capture, so up to 160 Msps the SoC
reduces the stream alone (two threads of `mt7996-stream`, NEON, each on a CPU
of its own, sending through sockets); at 320 Msps neither the SoC nor the
radio's two cores can touch every sample, so the radio reduces 10 of every 16
chunks itself (they still leave zero-copy) and the SoC the 6 between: 14 bits
per sample pair, 4.6 Gbit/s, on a 5 Gbit/s link. The host puts both back as
14-bit samples in one stream; see the top-level README's table.

## Control path

The host talks to our WM through words in its mailbox page in patch SRAM,
which the driver writes and reads (`W1700K_SDR_CTL`); during a stream the
driver's pump performs them between sweeps. Two mechanisms share it:

- **Radio commands** (BRINGUP, SETUP, RATE, DCOC, CAPTURE, SELECT, STREAM) in our WM's
  status block, each acknowledged with a result, the first hardware failure
  and its duration. A STREAM command runs the producer and is acknowledged
  when the stream ends.
- **RF commands** in the control mailbox: tune, gain (global or single-chain `GAIN_CHAIN` on `MT7996_PHY_RXGAIN(band, chain)`), filter, RC trim, status,
  lock state and band switch. Our WM builds each command's register program
  and its interpreter runs it in slices between stream chunks (or at once
  without a stream), never waiting inside a slice, so a retune does not stall
  a 320 Msps stream. Each program is stamped with the chunk numbers at which
  it started and finished, so samples after a change can be selected exactly.

What is controllable mid-stream: the LO of each A-die (any Hz it locks at,
found per unit at load; on its 2.98 Hz or 11.9–14.3 Hz grid), AGC on/off,
manual LNA and LPF gain, the analog filter bandwidth (20–320 MHz) and its RC
trim, and the captured band. Every band is set up at load, so switching bands
is one write of the capture engine's source field (ICAPCR8); the stream's rate
follows the band. A new sample rate is a RATE between streams.

The same mailbox also takes raw register programs (MMIO and A-die SPI) for
development and register discovery; regular operation uses only commands.

## On-unit service coexistence

Because the MT7996 has a single capture DMA ring, radio-owning services (`sniffer`, `elrs`, `esb`, `droneid`, `spectrum`, `radar`, `sdr`, opt-in `--with-tx` `tx`, or host `w1700k load`) are mutually exclusive, declared centrally in [`services/manifest.json`](../services/manifest.json), coordinated on the unit via `/usr/sbin/w1700k-radio-claim` + `/etc/w1700k/radio-owners.list`, and record ownership in `/tmp/w1700k-state.json`. Operators can switch directly from the live multi-band `w1700k-spectrum` canvas into any frequency-compatible RX decoder via Hub `POST /api/handoff`, which strictly validates and writes `/run/w1700k-<svc>/override.conf` before invoking the `<200 ms` warm-radio handoff and redirecting to `/svc/<id>/`. Optional per-band absolute dBm calibration profiles (`cal.json`, `<= 64 KiB`, schema v1) are loaded by `services/common/src/cal.{h,c}` (search order `--cal` / `W1700K_CAL_PATH` → `/etc/w1700k/cal.json` → `/run/w1700k-cal.json`, never mounting `/durable`) and `host/w1700k/cal.py`, precomputing per-bin offsets on gain/profile changes in `w1700k-specd` with transparent `dBFS` fallback when absent or under hardware `AGC`. All service wrappers run daemons through `/usr/sbin/w1700k-logcap` to capture stdout/stderr into strictly size-bounded tmpfs rings under `/run/w1700k-logs/<svc>.log` (+ `.log.1`, `<1 MiB` total RAM across all services, zero NAND wear) and track unexpected respawns in `/run/w1700k-logs/<svc>.restarts` for Hub crash-loop detection (`>= 3` restarts in `60 s`) and redacted `GET /api/logs/<id>` inspection. `w1700k-hubd` and `w1700k-gpsd` (`gpsview`, `/dev/ttyS2` only) never claim `/dev/w1700k-sdr` DMA ownership (`w1700k-hubd` probes OTA state via strictly read-only `system-update status-ro` using read-only `ubi0`/U-Boot env + `/run/w1700k-ota-confirmed`, never calls `w1700k-overrides restore` at boot, serves `GET /api/diag` from the driver's lockless cached `sdr_read()` status via `O_RDONLY | O_NONBLOCK` plus read-only `/sys` & `/proc` telemetry — guaranteeing zero `/durable` attaches or NAND writes during boot and background polling — drives fail-safe `nct7802` PWM fan curves `auto|quiet|max` via `services/hub/src/thermal.c` on the 5 s health tick plus opt-in `IDLE_RADIO_SLEEP_S` MT7996 eco-idle reset via `/usr/sbin/mt7996-download --reset` only when no radio service is running, and exposes live `GET|POST /api/led` mode switching to `/run/w1700k-led/mode` plus thermal-failsafe Priority 5 hints in `/run/w1700k-led-hints/hub` for `w1700k-led`'s optional `LED_MODE=tactical` mode), so both stay available alongside any radio service. `w1700k-sigwatchd` attaches as a local companion to `w1700k-sniffd` (`TCP :57012`) plus passive EFR32 BLE (`/dev/ttyS1`), emits atomic tmpfs tactical LED hints (`/run/w1700k-led-hints/sigwatch`, TTL 10 s), provides an opt-in asynchronous HTTP webhook worker (`webhook.c`, strictly non-blocking with SSRF/CRLF protection and per-category cooldown), and optionally reads Band-0 WF4 DFS/RDD radar pulse descriptors from the WM's lock-free patch-SRAM ring (`0x0090b580` / ring `0x0090b5c0`, [`firmware/radio/rdd_mon.c`](../firmware/radio/rdd_mon.c)) via `W1700K_SDR_CTL` (which the kernel stream pump services between capture sweeps without claiming the DMA ring or interfering with `CTL_BASE`). `w1700k-esb-videod` attaches as a local companion to `w1700k-esbd` (which runs NEON wideband burst detection with per-chain `10 Hz` LPF-first auto-gain, 64-tap `fir20` 8.0 Msps DDC with selective Blind 2-RX `w_⊥` IRC nulling retry, rate-matched 1M/250k pre-LPF + Gaussian matched-filter GFSK demodulation, selective 4-state GFSK Viterbi MLSE + preamble/address CFO refinement retry, confirmed-address Chase-1/2 CRC-16 rescue, and on-demand **Weak-Signal Focus / Target Lock** combining pre-ADC `20/40 MHz` narrowband isolation + `40/80 Msps` decimation, cached-steering 2-RX MMSE-IRC, baseband GFSK SIC, and locked-target Chase-3 `0x40` while preserving `wide`/`320 MHz` as the unlocked always-on default) over `unix:///tmp/esb.sock` (plus loopback `GET/POST /api/focus` relay to `127.0.0.1:57015/api/control`, `0x40` Huffman MCU row validation, and a pure-C11 TDM `254->1`/`A5A5A5A5` & 2.4 GHz GFSK audio inspector/decoder via `esbv_audio.c` serving `/api/audio` + `/api/audio/pcm` for WebAudio playback), without opening `/dev/w1700k-sdr`. See [services.md](services.md).

## Firmware

The MT7996's three processor types (WM, WA, DSP) are RISC-V. The ROM
authenticates neither the patch's hook table nor, behind our CRC hook, the RAM
images, so our code runs from the patch onward. All three DSP cores (`DSP0`,
`DSP1`, `DSP2`) run `firmware/dsp/occ.c` and emit an immediate per-snapshot
compact summary (`OCC_FAST_SUMMARY` at DTCM `+0x8600`) alongside the full
64-snapshot `occ_report`. A non-blocking WM CRAM scheduler
(`firmware/radio/triband_occ.c`, stepped from `wm_main()` and `producer.c` via
function pointers when streaming lag is low and yielding to host `CTL`,
`OCC_PERIOD`, and `--with-tx` `TXBR`) feeds `DSP0`/`DSP1`/`DSP2` via `MEM_DMA`
from either the active `ICAP0` UMAC pool or non-blocking one-shot SYSRAM window
snapshots (`ICAP1`/`ICAP2` while streaming, `ICAP0` when idle) and publishes
seqlock-protected 2.4 / 5 / 6 GHz occupancy and 64-bin spectrum summaries at
`MT7996_PROBE_TRIBAND_BASE` (`0x0090f100`), read by `w1700k-hubd` and
`w1700k-sigwatchd` via read-only `W1700K_SDR_CTL` with zero stream ownership.
See [platform-and-firmware.md](platform-and-firmware.md#5-mt7996-risc-v-firmware-firmware).

## Hardware reference

`include/hw/` documents every register the project knows as C headers; our
firmware reaches registers only by these names. See
[platform-and-firmware.md](platform-and-firmware.md#6-hardware-register-reference-includehw).

## Multi-workstation adoption & release provenance

- **Second-Workstation Adoption (`init/adopt.py`):** A workstation that did not run the initial serial `init/install.py` can adopt an already-installed unit over SSH (`uv run init/adopt.py --host 10.77.0.1 [--key ...] [--unit ...] [--host-key-fingerprint SHA256:...] [--dry-run]`). All remote reads are strictly read-only with **zero NAND writes** and **zero `/durable` mounts**: it verifies the unit's Ed25519 SSH host key, reads runtime serial from `/proc/device-tree/chosen/w1700k,serial` or the read-only `calibration` MTD window (`/dev/mtdXro`, `0x800` bytes, extracting only `serial_number=` and discarding all other fields), fetches `/etc/w1700k/network.conf`, `/root/.ssh/authorized_keys`, `/etc/dropbear/dropbear_ed25519_host_key`, and running rootfs SHA-256 via `system-update status-ro`, and initializes `$XDG_DATA_HOME/w1700k/units/<SERIAL>/` so `init/flash.py --rootfs --ssh` works seamlessly.
- **Optional Ed25519 Release Provenance (`tools/release_sign.py` + `init/flash.py --verify-key`):** Pure-Python stdlib RFC 8032 Ed25519 signing and verification (`keygen`, `sign`, `verify`) of `w1700k-update.tar` bundles (embedded `manifest.sig` via `--embed` or sidecar `.sig`) and standalone `rootfs.squashfs` / image manifests (`manifest.sig`). Passing `--verify-key <pubkey>` (accepting `w1700k-ed25519-pub-v1` or OpenSSH `ssh-ed25519` public keys) to `init/flash.py` verifies the Ed25519 signature and SHA-256 digests before provisioning or connecting to the unit, while omitting `--verify-key` remains 100% backward-compatible.
