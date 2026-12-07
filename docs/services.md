# On-Unit Services Reference

All on-unit user-space services live under [`services/`](../services/), are declared in [`services/manifest.json`](../services/manifest.json) (consumed by `build.py`, `platform/linux/sdr.py`, `platform/rootfs/build.py`, `tools/sandbox_deploy.py`, and validated by `tools/service_manifest.py` & `tests/test_service_manifest.py`), and share common radio, GPS, TCP/Unix socket streaming, Viterbi, and vendored DSP libraries under [`services/common/`](../services/common/). They run directly on the AN7581 quad-core Cortex-A53 SoC from the 1 GiB DMA ring, so only decoded packets, telemetry, or video frames cross Ethernet (a standard 1 GbE link suffices for every on-unit receiver). `services/tx/` is an opt-in build path (`uv run build.py --with-tx`) omitted completely from default receive-only images.

| Service | Directory | Binary | Unit CLI / Config | Ports / Endpoints | Boot Default |
| --- | --- | --- | --- | --- | --- |
| **Control Hub** | [`services/hub/`](../services/hub/) | `w1700k-hubd` | `w1700k-hub` / `hub.conf` | `http://10.77.0.1/` (`:80`) | Enabled |
| **Wideband SDR Stream** | [`services/hub/`](../services/hub/) | `w1700k-sdrd` | `w1700k-sdr` / `sdr.conf` | `UDP 10.77.0.10:7700` | On-demand |
| **802.11 Wi-Fi Sniffer** | [`services/sniffer/`](../services/sniffer/) | `w1700k-sniffd` | `w1700k-sniffer` / `sniffer.conf` | `TCP@10.77.0.1:57012` | Enabled |
| **Counter-Surveillance (SigWatch)** | [`services/sigwatch/`](../services/sigwatch/) | `w1700k-sigwatchd` | `w1700k-sigwatch` / `sigwatch.conf` | `http://10.77.0.1:57018/` | On-demand (companion to `sniffer`) |
| **GNSS / GPS Viewer** | [`services/gps/`](../services/gps/) | `w1700k-gpsd` | `w1700k-gpsview` / `gpsview.conf` | `http://10.77.0.1:57019/`, `TCP :57020`, `127.0.0.1:57021` | On-demand (independent of MT7996) |
| **ExpressLRS 2.4 GHz** | [`services/elrs/`](../services/elrs/) | `w1700k-elrsd` | `w1700k-elrs` / `elrs.conf` | `http://10.77.0.1:57013/` | On-demand |
| **nRF24 / ESB / XN297** | [`services/esb/`](../services/esb/) | `w1700k-esbd` | `w1700k-esb` / `esb.conf` | `TCP@10.77.0.1:57014`, `unix:///tmp/esb.sock`, `http://10.77.0.1:57015/` | On-demand |
| **ESB Video Monitor** | [`services/esb-video/`](../services/esb-video/) | `w1700k-esb-videod` | `w1700k-esb-video` / `esb-video.conf` | `http://10.77.0.1:57017/` | On-demand (companion to `esb`) |
| **DJI OcuSync DroneID** | [`services/droneid/`](../services/droneid/) | `w1700k-droneidd` | `w1700k-droneid` / `droneid.conf` | `http://10.77.0.1:57016/` | On-demand |
| **RF Spectrum Analyzer** | [`services/spectrum/`](../services/spectrum/) | `w1700k-specd` | `w1700k-spectrum` / `spectrum.conf` | `http://10.77.0.1:57022/` | On-demand |
| **Wi-Fi / OFDM Micro-Doppler Radar** | [`services/radar/`](../services/radar/) | `w1700k-radard` | `w1700k-radar` / `radar.conf` | `http://10.77.0.1:57023/` | On-demand |
| **Full-Duplex TX SDR** *(`--with-tx`)* | [`services/tx/`](../services/tx/) | `w1700k-txd` | `w1700k-tx` / `tx.conf` | `TCP/UDP :7701` (IQ), `TCP :7702` (JSON) | Disabled (`TX_ENABLE=0`, loopback ePA OFF) |

---

## 1. Shared Foundation (`services/common/`)

To eliminate cross-service coupling, every shared C module and vendored library lives in [`services/common/`](../services/common/):

- `services/common/src/radio.c`, `radio.h` — MT7996 WM mailbox bring-up (`BRINGUP`, `FILTER`, `SETUP`, `CAPTURE`, `SELECT`, `STREAM`), mid-stream gain/filter commands, EEPROM loading (matching `host/w1700k/radio.py`), and **Warm-Radio Fast Handoff** (`radio_try_warm` / `radio_try_warm_multi` / `radio_warm_mark` / `radio_warm_invalidate`): verifies state/warm JSON (`loaded: true`, matching `boot_id`, matching `firmware.json` SHA-256, non-TX/non-loopback RX session) plus live WM mailbox health (`MT7996_PROBE_OWN_WM_MAGIC`, version, `WM_STATE_RUNNING`, locked `WM_UNLOCK == 0`, `RADIO_STATE_UP` + band readiness, idle `REQ == ACK`, live heartbeat) to reconfigure bands in `<200 ms` (`RATE` + `CAPTURE` + `FILTER` + `TUNE` + `SELECT` + `GAIN` + `LOCKS`), transparently falling back to full cold `RESET_MT` + `DOWNLOAD` + `BRINGUP` on any mismatch, failure, `--cold`, or `W1700K_COLD_BRINGUP=1`.
- `services/common/src/cal.c`, `cal.h` — Per-band absolute dBm calibration profile loader & lookup (`version: 1` `cal.json` schema with `<= 64 KiB` cap, strict RFC 8259 JSON parsing rejecting NaN/Inf and out-of-range `[-150, +50] dB` offsets, search order `--cal` / `W1700K_CAL_PATH` → `/etc/w1700k/cal.json` → `/run/w1700k-cal.json` without ever mounting `/durable`, exact `(lna, lpf)` rung linear frequency interpolation with edge clamping, and measured-step nearest-rung fallback; matched to `< 1e-4 dB` by `host/w1700k/cal.py` and generated/validated by `tools/rfbench/calibrate.py`).
- `services/common/src/gps.c`, `gps.h` — Exclusive `flock`-locked NMEA 0183 reader (`/dev/ttyS2`, 921600 baud) with volatile WAAS/SBAS enable (`$PAIR410,1` + `$PAIR400,2`), automatic fallback to the local `127.0.0.1:57021` clean NMEA mirror whenever `w1700k-gpsd` owns `/dev/ttyS2`, fix assembly (`GGA`, `RMC`, `ZDA`, `GST`), UTC capture timestamping, and conservative two-fix clock stepping (0.25 s deadband, rejects dates before 2024).
- `services/common/src/server.c`, `server.h` — Zero-allocation lock-free ring broadcaster serving live TCP and Unix domain socket (`--pcap-unix`) clients with per-client cursors and `TCP_NODELAY`.
- `services/common/src/viterbi.c`, `viterbi.h` — K=7 rate-1/2 Viterbi decoder (SIMD + scalar) shared by 802.11 OFDM/HT and ExpressLRS FLRC.
- `services/common/src/ddc_taps.h` — Shared half-band decimation filter taps (`7 / 15 / 47` taps, generated by `services/sniffer/tools/design_filters.py`) used by `sniffer`, `elrs`, `esb`, and `droneid`.
- `services/common/third_party/kissfft/` — Unmodified KISS FFT 131.1.0 (BSD-3-Clause).
- `services/common/third_party/minmea/` — Unmodified minmea 1.0.0 (MIT grant).

### Radio Ownership & Mutual Exclusion

Because the MT7996 has one capture ring, only one radio-owning service (`sniffer`, `elrs`, `esb`, `droneid`, `spectrum`, `radar`, `sdr`, opt-in `--with-tx` `tx`, or a host `w1700k load` session) runs at a time:

- **`w1700k-hubd`** never opens `/dev/w1700k-sdr` and stays running permanently.
- **Shared Radio Claim Helper (`/usr/sbin/w1700k-radio-claim` & `/etc/w1700k/radio-owners.list`):** Starting any radio service via the Control Hub or `w1700k-<svc> start` invokes `/usr/sbin/w1700k-radio-claim <svc>`, which serializes claims with an atomic `/tmp/w1700k-radio-claim.lock` lockdir, validates `<svc>` against `/etc/w1700k/radio-owners.list` (generated from `services/manifest.json`), and cleanly stops every other installed radio owner (skipping absent optional scripts such as `w1700k-tx` on RX-only images and preserving companion stop behavior such as `w1700k-esb stop` stopping `w1700k-esb-video`). Radio wrappers also delegate idle/busy checks to `w1700k-radio-claim busy <svc>`. Once started, the daemon writes its ownership record to `/tmp/w1700k-state.json`. Stopping an RX service cleanly halts the stream, leaves the WM alive without resetting MT7996, unlinks `/tmp/w1700k-state.json`, and writes a clean-stop warm marker (`/tmp/w1700k-state.json.warm`) carrying the current `boot_id` and `firmware.json` SHA-256 so the incoming RX service can perform a `<200 ms` warm handoff. Any error exit, `SIGKILL`, `w1700k-tx` (`--with-tx` / loopback) session, `--cold` flag, or `W1700K_COLD_BRINGUP=1` invalidates warm state and forces a full cold `RESET_MT` + `DOWNLOAD` + `BRINGUP`.
- **`w1700k-sigwatchd`** does not open `/dev/w1700k-sdr`; it attaches as a companion to `w1700k-sniffd` over `TCP :57012` (auto-starting `sniffer` if needed) and optionally reads passive BLE advertisements from the EFR32MG21 on `/dev/ttyS1`.
- **`w1700k-gpsd`** (`w1700k-gpsview`) never opens `/dev/w1700k-sdr`; it opens only `/dev/ttyS2` and re-serves a clean NMEA mirror on `127.0.0.1:57021`, so it runs simultaneously alongside any radio service without conflict.
- **`w1700k-esb-videod`** does not open `/dev/w1700k-sdr`; it attaches as a companion to `w1700k-esbd` over `unix:///tmp/esb.sock`. Starting `esb-video` leaves `esb` running (and auto-starts `esb` if needed).
- All default configs live in [`platform/rootfs/overlay/etc/w1700k/`](../platform/rootfs/overlay/etc/w1700k/) and control scripts in [`platform/rootfs/overlay/usr/sbin/`](../platform/rootfs/overlay/usr/sbin/). Per-unit overrides placed in `~/.local/share/w1700k/units/<SERIAL>/` replace them on install or OTA flash.
- All four wideband sniffers share the same forced-gain ladder (`auto`: LNA/LPF `{4,9} -> {3,9} -> {2,9} -> {1,9} -> {0,9} -> {0,5} -> {0,0}` with measured steps `0, 5.6, 11.4, 17.5, 24.3, 32.3 dB`), optional hardware `agc`, or fixed `LNA,LPF`.

---

## 2. Control Hub & Wideband SDR Launcher (`services/hub/`)

### Control Hub (`w1700k-hubd`)

Single-threaded `poll()` HTTP/1.1 portal listening on `http://10.77.0.1/` (configured via `/etc/w1700k/hub.conf`) with an embedded SPA (`services/hub/web/index.html`) and zero external dependencies.

- **Thermal-Aware PWM Fan Curve & Opt-In MT7996 Eco-Idle Auto-Sleep (`thermal.c`, `/etc/w1700k/thermal.conf`):** Driven on `w1700k-hubd`'s 5-second health tick using `nct7802` hwmon (`pwm1` / `pwm1_enable`, reusing `health.c`'s faulted-diode filtering). Supports `FAN_PROFILE=auto|quiet|max` (default `auto`: `<45 °C` 40% / PWM `102`, linear `45..70 °C` `102..230` with `2.5 °C` downward hysteresis; `quiet`: `<50 °C` 30% / PWM `76`, linear `50..72 °C` `76..220`; `max`: 100% / PWM `255`) with mandatory **100% fail-safe PWM (`255`)** on `>= 75 °C` (held to `<= 72 °C`), missing/faulted/NaN sensor, or clean daemon exit (restoring original `pwm1_enable` if hardware auto was active). During thermal failsafe, `w1700k-hubd` also emits a Priority 5 (`fault`) atomic tmpfs hint in `/run/w1700k-led-hints/hub` (TTL 15 s) for tactical front-LED alerting. Optional `IDLE_RADIO_SLEEP_S=0..3600` (default `0`, disabled) cleanly invokes `/usr/sbin/mt7996-download <dev> --reset` via non-blocking `execv` and clears `.warm` when no radio owner has been active for `IDLE_RADIO_SLEEP_S` seconds, auto-clearing `radio_eco_sleep` as soon as any radio service starts. Exposes `fan_profile`, `pwm_pct`, `thermal_failsafe`, `idle_sleep_s`, `radio_eco_sleep`, and `led_mode` in `GET /api/services` `system`, `POST /api/thermal` (strictly validated, atomically writing `/run/w1700k-hub/thermal.conf`), `GET|POST /api/led` (live `sdr` / `tactical` front LED switch writing `/run/w1700k-led/mode`), and compact Fan Profile + LED Mode selectors in the Hub health strip.
- **Non-blocking service orchestration:** Runs `/usr/sbin/w1700k-*` scripts asynchronously in isolated process groups with bounded timeouts (35 s) so `GET /` and `GET /api/services` remain responsive at all times.
- **5-second System CPU & Hardware Health Strip:** Samples `/proc/stat`, `/proc/loadavg`, `/sys/class/hwmon/` (`nct7802` board/remote temperature and fan RPM), `/proc/meminfo`, `/work` `statvfs`, every non-`lo` interface under `/sys/class/net` (`operstate`, `carrier`, `speed`, `duplex`, `mtu`, and primary IPv4 via `getifaddrs()` without ever reading interface MACs, ordered deterministically as `eth1`, `eth2`, `lan3`, `lan4`, other external NICs, then internal `eth0` tagged `role: "dsa"` / `internal: true`), `/proc/device-tree/chosen/w1700k,board` (sanitized), and `/proc/uptime` every 5 seconds, plus non-blocking strictly read-only `system-update status-ro` probing (reading only read-only `ubi0`/U-Boot env and `/run/w1700k-ota-confirmed` — never mounting `/durable` or writing NAND). Exposes `system: {cpu_pct, ncpus, cores, load1, sample_s, temp_c, fan_rpm, mem_avail_mb, work_free_mb, eth1_mbps, eth1_mtu, interfaces: [{name, state, carrier, speed_mbps, duplex, mtu, ipv4, internal, role?}], board, uptime_s, ota_pending}` in `/api/services`, rendered as compact zero-CDN health pills (including per-interface link badges for every port, even link-down or unaddressed ones) with amber/red thermal (`>75 °C` / `>85 °C`) and stalled-fan (`0 RPM`) alerts plus a one-click **Confirm OTA** banner when `ota_pending == true`.
- **Single-Origin Reverse Proxy (`/svc/<id>/*`):** Non-blocking `poll()`-driven TCP tunnel forwarding HTTP, Server-Sent Events (SSE), and MJPEG streams from `http://10.77.0.1/svc/<id>/...` to strictly allowlisted local HTTP SPA services (`sigwatch`, `gpsview`, `spectrum`, `radar`, `elrs`, `esb`, `esb-video`, `droneid`) so every Web UI works through a single `:80` origin (including `ssh -L 8080:10.77.0.1:80`). All on-unit SPAs use relative `./api/...` and `./events` paths so both direct `:570xx` ports and `/svc/<id>/` work identically.
- **Runtime Config Drawer (`/api/config/<id>`):** Per-card **Configure** modal backed by strict per-service key/value whitelist validation (rejecting shell metacharacters, newlines, and non-whitelisted keys like `*_EXTRA` or `*_PORT`), writing atomically to `/run/w1700k-<svc>/override.conf` (tmpfs, zero NAND wear), plus an explicit opt-in **Save to `/durable`** / **Clear `/durable`** action (`POST /api/config/<id>/durable` via `w1700k-overrides`, respecting `/run/durable.lock`). `w1700k-overrides save|clear|restore` is strictly operator-triggered and never runs automatically during boot so `verify-storage` maintains zero boot-time NAND writes.
- **Sanitized Diagnostics Drawer (`GET /api/diag`) & `tools/hardware_report.py`:** Read-only diagnostic snapshot collecting kernel/uptime/board/model, `nct7802` hwmon temperatures/fan/PWM, RAM & `/work` tmpfs stats, UBI wear (`max_ec`, `bad_pebs`) & MTD bad-block/ECC stats (pure sysfs, zero NAND writes, never mounts `/durable`), NIC speed/MTU/link/drop/error counters (never reads interface MACs), lockless `w1700k_sdr` cached driver status + PCIe link + firmware summary, and active service PIDs/states/RSS — strictly redacting serial numbers, MACs, IPv4s, Wi-Fi SSIDs/PSKs, tokens, and SSH/PEM keys. Accessible in-browser via the **Diagnostics** modal (one-click Copy / Download `.txt` or `.json`) or from a host via `uv run tools/hardware_report.py` (over SSH or `--from-hub` HTTP without SSH).
- **Bounded In-RAM Service Log Ring & Crash-Loop Visibility (`w1700k-logcap` + `GET /api/logs/<id>`):** Every on-unit service wrapper (`w1700k-{sniffer,sigwatch,gpsview,elrs,esb,esb-video,droneid,spectrum,radar,sdr,hub,tx}`) launches its daemon through `/usr/sbin/w1700k-logcap`, capturing stdout/stderr into strictly size-bounded tmpfs files under `/run/w1700k-logs/<svc>.log` (rotated to `.log.1` at `40 KiB` default -> max `80 KiB`/service, `<1 MiB` total RAM across all services, zero NAND wear; gracefully falls back to plain `exec` if `/run/w1700k-logs` is unavailable). Unexpected exits (when `<run_dir>/hold` is absent) increment `/run/w1700k-logs/<svc>.restarts` with a sliding-window timestamp list; `>= 3` restarts within `60 s` flags `crash_loop: true` in `/api/services` and displays a red **Crash-Loop** badge on the Hub card (or an amber restart-count badge when `restarts > 0`). Each card includes a **Logs** drawer querying `./api/logs/<id>?tail=200` (strictly allowlisted service IDs including `hub`, bounded tail across `.log.1`+`.log`, redacted via `diag_redact_text()`, with tail-size selector, Refresh, and Copy Logs).
- **HTTP API:**
  - `GET /` — Embedded Control Hub SPA.
  - `GET /api/services` (alias `GET /api/status`) — Live JSON status of all managed services (`sniffer`, `sigwatch`, `gpsview`, `spectrum`, `radar`, `elrs`, `esb`, `esb-video`, `droneid`, `sdr`, plus opt-in `tx`, each with `restarts` and `crash_loop`), active radio owner, GPS & EFR32 BLE hardware/port state, read-only `triband_occ` (`DSP0`/`DSP1`/`DSP2` 2.4/5/6 GHz occupancy & 16-bin sparkline summaries from `0x0090f100` via `services/common/src/triband_occ.{h,c}`, holding zero stream ownership and gracefully reporting `available: false` when the radio is absent or in eco-sleep), and `system` CPU + hardware health + OTA state telemetry.
  - `GET /api/logs/<id>[?tail=200]` — Strict allowlist (`sniffer`, `sigwatch`, `gpsview`, `spectrum`, `radar`, `elrs`, `esb`, `esb-video`, `droneid`, `sdr`, `hub`, plus `tx` when installed; rejects traversal/unknown IDs) returning redacted last `N` lines (`1..500`) across `/run/w1700k-logs/<id>.log.1` + `.log` plus restart count, recent 60 s count, `crash_loop`, `last_exit`, and `last_code`.
  - `GET /api/diag[?format=txt][&download=1]` — Read-only redacted diagnostic snapshot in JSON (default) or plain text (`format=txt`), with optional `Content-Disposition: attachment` download (`download=1`).
  - `POST /api/action` — JSON control endpoint supporting service `start` / `stop` (with optional validated per-service `overrides` object merged atomically into `/run/w1700k-<svc>/override.conf`, plus legacy SDR/TX runtime options), `{"service":"all","action":"stop"}` (stops every service and releases `/dev/w1700k-sdr`), `{"service":"ota","action":"confirm"}` (guarded by `ota_pending == true`), and `gps` / `efr32` hardware power & `--keep` boot switch toggling.
  - `POST /api/handoff` — Click-to-Demodulate handoff endpoint accepting `{"service":"<id>","freq_mhz":...,"band":"2g4|5g|6g","overrides":{...}}` (strictly rejecting `tx`, incompatible bands, out-of-range frequencies, unknown keys, and shell metacharacters with HTTP `400` and zero file writes), atomically writing frequency-derived + caller overrides (preserving `ESB_FILTER=320` default unless explicitly overridden), starting the target via `<200 ms` warm-radio handoff, and returning `{ok, service, freq_mhz, band, overrides_written, redirect_url, spa_port}`.
  - `POST /api/ota/confirm` — Guarded one-click OTA confirmation endpoint running `system-update confirm` asynchronously when `ota_pending == true` (returns `409 Conflict` when no unconfirmed OTA is pending; on success or `nothing is staged`, clears `ota_pending` and touches `/run/w1700k-ota-confirmed`).
  - `GET|POST /api/led` — Inspect or switch the front status LED mode live between `sdr` (default upstream vocabulary) and `tactical` (field priority alerts) via atomic `/run/w1700k-led/mode` (zero NAND writes, zero restart).
  - `GET|POST /api/identify` — Inspect (`{ok, active, remaining_s}`) or trigger (`{"duration_s": 60}`, default `60`, range `1..300`, or `{"stop": true}` to cancel early) a 60-second alternating red/blue front LED identify blink via atomic `/run/w1700k-led/identify` (tmpfs, zero NAND writes). Backed by the Hub header **Identify** button (next to **Diagnostics**) with a device dropdown listing serial and IP (`system.serial` cached once at startup from `/proc/device-tree/chosen/w1700k,serial` or read-only `/dev/mtdXro` `"calibration"` `0x800`-byte identity window via `O_RDONLY` with zero NAND writes, and never exposed in `/api/diag`, plus `system.identify_remaining_s` in `GET /api/services`).
  - `GET|POST /api/config/<id>` — Inspect schema/values and atomically update `/run/w1700k-<svc>/override.conf` (strict whitelist).
  - `POST /api/config/<id>/durable` — Opt-in persistent `save` or `clear` of `/durable/overrides/<id>.conf` via `w1700k-overrides` (guarded against `/run/durable.lock`).
  - `GET|POST|... /svc/<id>/*` — Single-origin reverse proxy to allowlisted local HTTP SPA daemons (redirecting `/svc/<id>` to `/svc/<id>/`).

### Wideband SDR Launcher (`w1700k-sdrd`)

Unit-side supervisor launched from the Hub's Wideband SDR card or `w1700k-sdr start` (configured via `/etc/w1700k/sdr.conf`):

- Loads MT7996 firmware and calibration EEPROM, brings up all three bands (`0` = 2.4 GHz, `1` = 5 GHz, `2` = 6 GHz), resolves the egress export interface (`SDR_IFACE`, or `ip route get "$SDR_DST_IP"` falling back to `EXPORT_IF`), verifies interface carrier/operstate (refusing down links or unknown speeds cleanly instead of assuming 10 GbE), applies optional `SDR_LINK_MBPS` / `--link-mbps` link-speed caps (e.g. `2500` for 10G-switch → 2.5G-host topologies), selects optimal packing (`auto`, `raw`, `half`, `full`, `split`, `16`, `14`, `8`, `7` — e.g. `14` at 160 Msps on 2.5 GbE, with automatic UDP fragmentation `piece = (mtu - 44) & ~15` on non-jumbo MTU 1500 links when `SDR_PIECE` is unset), starts `mt7996-stream` exporting UDP IQ to `10.77.0.10:7700`, emits both requested `packing_req` and resolved `packing` in `status.json`, and writes a controller-compatible `/tmp/w1700k-state.json` (with `packing_manual` populated only for explicit non-`auto` overrides).
- Host tools (`w1700k-stream`, `w1700k-spectrum`, `sdr-recv`, `driver=w1700k`, and `host/bin/w1700k tune|band|stop`) attach seamlessly to a Hub-launched stream, clamping any restored `link_mbps` against host `export.link_mbps` when configured.

---

## 3. 802.11 Wi-Fi Sniffer (`services/sniffer/`)

`w1700k-sniffd` is enabled at boot by default (`SNIFFER_ENABLE=1`). It runs **simultaneous tri-band 802.11 wardriving** and serves a unified live **pcapng** stream over TCP on `10.77.0.1:57012`:

- **2.4 GHz (Band 0, MT7976):** Continuous simultaneous all-13-channel wideband IQ at **160 Msps** (`LO = 2442 MHz` — nothing hops).
- **5 GHz (Band 1, MT7977) & 6 GHz (Band 2, MT7977):** Receive-only MT7996 hardware LMAC/RMAC monitor mode (`SNIFFER_TRIBAND=1`, `SNIFFER_MAC_DWELL_MS=110`), sweeping all 25 5 GHz channels (`UNII-1/2A/2C/3`, ch 36–165) and all 15 6 GHz PSC channels (ch 5–229) via 2.05 µs zero-PLL subband switching + non-blocking LO steps at `0.4%` Cortex-A53 CPU and merging valid-FCS management frames into the same `:57012` stream.

```sh
wireshark -k -i TCP@10.77.0.1:57012
# Or Kismet via FIFO:
mkfifo /tmp/w1700k.pcapng
nc 10.77.0.1 57012 > /tmp/w1700k.pcapng &
kismet -c /tmp/w1700k.pcapng:type=pcapfile,name=w1700k --override wardrive
```

### Supported PHYs & Frame Selection

| Format | Support |
| --- | --- |
| **802.11b (DSSS/CCK)** | 1, 2, 5.5, 11 Mbit/s, long and short preambles |
| **802.11g (OFDM)** | 6–54 Mbit/s |
| **802.11n (HT mixed)** | 1 spatial stream, 20 MHz, BCC, MCS 0–7, both guard intervals, A-MPDU subframe splitting |
| **Header-only** | Multi-stream HT, 40 MHz HT, LDPC/STBC, VHT, HE, EHT (0-length PSDU radiotap records with `--frames all --header radiotap`) |

- **Default mode (`SNIFFER_FRAMES=mgmt`):** Demodulates only the first 16 octets of every PPDU to inspect the MAC header; non-management frames are skipped immediately without down-converting their remaining samples, allowing the four Cortex-A53 cores to keep up with busy bands.
- **All frames (`SNIFFER_FRAMES=all`):** Decodes all supported data, control, and management frames; bursts arriving more than `--shed-ms` (400 ms) late shed duplicate management frames (>1/s per transmitter/subtype) and bursts past 80% of the 1.7 s ring are dropped and reported in pcapng `epb_dropcount` and Interface Statistics Blocks.

### Capture Format, GPS & Levels

- **Headers (`SNIFFER_HEADER=ppi|radiotap`, `SNIFFER_FORMAT=pcapng|pcap`):** Default `ppi` (DLT 192) carries 802.11-Common, 802.11n MAC+PHY, and PPI GPS (type 30002 v2, read directly by Wireshark and Kismet >2026-10-R1). In `pcapng`, every packet block also carries Kismet custom option `2989` (enterprise `55922`, `'G'` v1, little-endian lat/lon/alt/time/error). `radiotap` (DLT 127) adds dB-from-full-scale signal/noise, A-MPDU reference, 50 ns preamble timestamp, and 0-length PSDU records.
- **GPS (`SNIFFER_GPS=1`, `SNIFFER_GPS_CLOCK=1`):** When the GPS receiver is enabled (`w1700k gps on --keep` + reboot; see [ble-zigbee-and-gps.md](ble-zigbee-and-gps.md)), every frame carries the last valid fix (valid 2.5 s), timestamps are UTC, and the unit clock is stepped when two consecutive fixes disagree by >0.25 s. Set `SNIFFER_GPS=0` to yield `/dev/ttyS2` to host `w1700k gps pty`.
- **dBm Levels (`SNIFFER_NOISE_DBM=-95`):** Estimated as `-95 dBm + 10·log10(frame_power / channel_noise)`, compensated for each rung of the `auto` gain ladder so strong nearby transmitters do not skew readings. Use `--cal DB` (in `SNIFFER_EXTRA`) for calibrated full-scale dBm, or `--noise-dbm none` to omit dBm fields.

### DSP Pipeline & Benchmarks

- **Detector (`detect.c`):** 64-pt FFT (2.5 MHz bins) every 12.8 µs, lower-quartile per-bin noise floor, narrowband (BLE/Zigbee) rejection, conjugate-coherence IQ mirror rejection, and centroid channel assignment with second-channel fallback.
- **DDC (`ddc.c`, `ddc_taps.h`):** NCO mix + three half-band FIR decimators (`7 -> 15 -> 47` taps, designed by `services/sniffer/tools/design_filters.py`) to 20 Msps.
- **Benchmarking:** Run `uv run services/sniffer/tools/bench.py` (or `--keep DIR` to generate synthetic `.iq` scenes for on-unit `--replay`), or `uv run --with numpy python3 tools/sniffer_bench.py` for dense wardriving (`mgmt` vs `all`) timing. See [wifi-silicon-offload.md](wifi-silicon-offload.md) for NEON/DSP optimizations and Approach #1/#2 hardware offload probes.

### Configuration (`/etc/w1700k/sniffer.conf`)

Key settings: `SNIFFER_ENABLE=1`, `SNIFFER_PORT=57012`, `SNIFFER_FORMAT=pcapng`, `SNIFFER_HEADER=ppi`, `SNIFFER_FRAMES=mgmt`, `SNIFFER_RATE=160` (`80` or `40` Msps reduces CPU load for fewer channels), `SNIFFER_LO=2442e6`, `SNIFFER_CHANNELS=1-13`, `SNIFFER_GAIN=auto`, `SNIFFER_NOISE_DBM=-95`, `SNIFFER_WORKERS=2`, `SNIFFER_PUMP_CPU=1`, `SNIFFER_BEACON_DEDUP_MS=250`, `SNIFFER_TRIBAND=1`, `SNIFFER_MAC_DWELL_MS=110`, `SNIFFER_GPS=1`, `SNIFFER_GPS_CLOCK=1`, `SNIFFER_GPS_BAUD=921600`, `SNIFFER_BAD_FCS=0`, `SNIFFER_PHY_RECORDS=1`, `SNIFFER_EXTRA=""`.

---

## 4. Counter-Surveillance — SigWatch (`services/sigwatch/`)

`w1700k-sigwatchd` is a lightweight companion service (`SIGWATCH_ENABLE=0` at boot, toggled from the Control Hub or `w1700k-sigwatch start`) that fuses live tri-band 802.11 management frames from `w1700k-sniffd` (`TCP :57012`, including embedded PPI/Kismet GPS coordinates), strictly passive BLE advertisement scanning on the onboard **EFR32MG21** (`/dev/ttyS1`, Silicon Labs BGAPI at 115200 baud, zero `SCAN_REQ` / zero RF transmit), and **Band-0 WF4 background DFS / RDD radar pulse monitoring** (Die 0 MT7976GN `k=4` independent TTG PLL -> `CONN_AFE0` 5th ADC -> Band-0 `BGRX`/`RDD1` -> PHY AHB bridge -> SYSRAM `0x0041F400` -> lock-free WM patch-SRAM ring at `0x0090b580` / ring `0x0090b5c0`, polled via `W1700K_SDR_CTL` without disturbing Band 0 ICAP0 streaming or Band 1/2 MAC monitoring). It serves a live counter-surveillance SPA on `http://10.77.0.1:57018/`.

### Detection Categories & Scoring

- **ALPR & Acoustic / Surveillance Sensors (`ALPR`):** Flock Safety, Raven acoustic detectors, Motorola/Vigilant, and related BLE/Wi-Fi signatures.
- **Law Enforcement / Bodycam & Fleet (`LE_GEAR`):** Axon Signal / bodycam & in-car wireless beacons.
- **Smart Glasses & Covert Cameras (`GLASSES_CAM`):** Ray-Ban Meta / EssilorLuxottica, Snap Spectacles, and covert Wi-Fi/BLE camera OUIs & manufacturer IDs.
- **Personal Trackers (`TRACKER`):** Apple AirTag / FindMy, Google FMDN / DULT (`0xFCB2`), Samsung SmartTag, Tile, and Chipolo.
- **Drone Remote ID (`DRONE_RID`):** ASTM F3411 Wi-Fi NAN / Beacon and BLE Legacy/Extended Remote ID broadcasts.
- **DFS / Radar Pulses (`DFS_RADAR`):** Independent Band-0 WF4 hardware radar pulse descriptors (`0.4 µs` timestamps, width, power, CSD RSSI) with automatic 5 GHz UNII-2A/2C channel sweep (`5260–5700 MHz`, or pinned frequency), constant-PRI radar burst classification (FCC Types 0–4 / ETSI Types 1–3, `150–5000 µs`, `≥ 4` pulses), and on-demand hardware self-test pulse injection (`RDD1_TOP_5`).
- **GNSS Jamming & Spoofing Fusion (`GNSS_JAM`, `GNSS_SPOOF`):** Non-blocking HTTP SSE subscriber (`gnss_ingest.c`) to `w1700k-gpsd` `/events` (configurable `--gps-url` / `--no-gps`, automatic backoff reconnect when `gpsd` is stopped). Tracks a rolling L1 AGC baseline (frozen during drops; alerts on sustained `> 8 dB` drop or AGC unlock), multi-constellation C/N0 collapse, active `w1700k-gpsd` jamming scan spikes (`peak_db ≥ 18 dB`), impossible kinematic position jumps (`> 300 m/s` implied ground speed without corrupting the last valid fix), and uniform high low-elevation C/N0 + clock/UTC jumps.
- **Cross-Service Event Bus (`FUSED` & service alerts):** Local `AF_UNIX` `SOCK_DGRAM` listener on `/tmp/w1700k-events.sock` (`chmod 0600`, configurable `--events-sock` / `--no-events`, unlinked on clean exit) accepting bounded, strictly allowlisted JSON datagrams from `services/common/src/event_emit.h` wired into `droneid`, `elrs`, `esb`, and `radar` (zero overhead when `sigwatch` is absent).
- **Skimmers, RF Attacks & Custom Rules (`SKIMMER`, `RF_ATTACK`, `WATCHLIST`):** HC-05/06 BLE skimmer patterns, deauth/disassoc floods, Pwnagotchi/Flipper/Marauder anomalies, plus live user-defined watchlist and allowlist rules persisted to `/tmp/w1700k-sigwatch-rules.jsonl`.
- **Decaying Threat Score:** Composite Eye Spy threat level with automatic decay (`-1/60 s`) and per-target alert cooldown (`120 s`; `30 s` for GNSS anomalies) to keep the live SSE feed signal-focused.
- **Tactical Front LED Hints, Opt-In WebAudio & Non-Blocking Webhook POST (`webhook.c`):** Emits bounded atomic tmpfs priority hints to `/run/w1700k-led-hints/sigwatch` (TTL 10 s: `alert` on ALERT/GNSS jam/spoof, `caution` on CAUTION/DroneID, `ok_gps` on GPS 3D fix + active sensor, `searching` otherwise). The SPA provides strictly **muted-by-default** user-gesture-unlocked WebAudio alert chimes (`Off` / `Alert Only` / `Caution + Alert`, volume slider, Test Chime; 100% DOM-only with zero `innerHTML`). Optional `SIGWATCH_WEBHOOK_URL` (disabled/empty by default) or runtime `POST /api/webhook` forwards JSON alert summaries (`{ts, severity, category, message, count, source}`) via a dedicated asynchronous worker thread (non-blocking `poll()` socket `<= 2.5 s` timeout, `>= 2 s` per-category cooldown, strict `http://` validation rejecting CRLF/whitespace/userinfo/link-local `169.254.0.0/16`/metadata SSRF targets, and sanitized `host:port`-only status reporting).
- **Tri-Band Background DSP Occupancy Strip (`services/common/src/triband_occ.{h,c}`):** Passively polls the MT7996 WM's lock-free tri-band occupancy block (`MT7996_PROBE_TRIBAND_BASE`, `0x0090f100`) via read-only `W1700K_SDR_CTL` (zero stream ownership, graceful `available: false` fallback), exposing `triband_occ` (`bands[0..2]` with `busy_pct`, `noise_floor_db`, `peak_db`, `bins[]`, `seq`, `fresh`) in `GET /api/status` and SSE `status` events, rendered as a compact DOM-only 2.4 / 5 / 6 GHz activity strip above the live scope.

### HTTP/SSE Endpoints & Configuration (`/etc/w1700k/sigwatch.conf`)

- `GET /` — Embedded Live Scope, Active Sightings, DFS/RDD Monitor tab, GNSS/Bus fusion pills, opt-in WebAudio alert controls, Live Alert Feed, Webhook Forwarding, and Rules/Allowlist SPA.
- `GET /api/status`, `GET /api/snapshot` (unified `status` + `gnss` + `alerts` + `sightings`), `GET /api/sightings`, `GET /api/alerts`, `GET /api/dfs[?since=SEQ]`, `POST /api/dfs` (`{"action":"tune","freq_mhz":0|5260..}` / `{"action":"test_pulse"}`), `GET /api/events` (SSE), `GET /api/rules`, `POST /api/rules`, `GET|POST /api/webhook` (`{"url":"http://..."}`, `{"url":""}` to disable, `{"action":"test"}`), `POST /api/clear`.
- Config keys (`sigwatch.conf`): `SIGWATCH_ENABLE=0`, `SIGWATCH_LISTEN=""`, `SIGWATCH_PORT=57018`, `SIGWATCH_WIFI_HOST=""`, `SIGWATCH_WIFI_PORT=""`, `SIGWATCH_BLE=1`, `SIGWATCH_BLE_DEV=/dev/ttyS1`, `SIGWATCH_BLE_BAUD=115200`, `SIGWATCH_DFS=1`, `SIGWATCH_DFS_DEV=/dev/w1700k-sdr`, `SIGWATCH_DFS_FREQ=0` (`0` = auto-sweep 5 GHz UNII-2A/2C DFS channels), `SIGWATCH_DFS_DWELL=500`, `SIGWATCH_GPS=1`, `SIGWATCH_GPS_URL=""` (defaults to local `gpsview` `/events`), `SIGWATCH_EVENTS=1`, `SIGWATCH_EVENTS_SOCK=/tmp/w1700k-events.sock`, `SIGWATCH_WEBHOOK_URL=""` (opt-in local HTTP receiver), `SIGWATCH_RULES=/tmp/w1700k-sigwatch-rules.jsonl`, `SIGWATCH_EXTRA=""`.

---

## 5. GNSS / GPS Viewer — WAAS, RTK & RF Jamming (`services/gps/`)

`w1700k-gpsd` (`w1700k-gpsview`, `GPSVIEW_ENABLE=0` at boot) connects to the onboard **Airoha AG3352Q** multi-constellation GNSS receiver (`/dev/ttyS2`, 921600 baud) without ever touching `/dev/w1700k-sdr`, so it can run alongside any radio service. It serves a live GNSS Web SPA on `http://10.77.0.1:57019/`, a raw TCP NMEA + binary RTCM3 stream on **`TCP :57020`** (for RTKLIB `strsvr` / `rtknavi` / `convbin`), and a clean local-only NMEA mirror on **`127.0.0.1:57021`** that `services/common/src/gps.c` automatically connects to so all on-unit sniffers keep receiving UTC time and fixes simultaneously.

### Features & Volatile Operating Modes

- **Live Telemetry SPA (`http://10.77.0.1:57019/`):** Fix/DOP/GST 1σ quality cards, polar constellation skyplot (GPS, GLONASS, Galileo, BeiDou, QZSS, SBAS/WAAS), per-PRN C/N0 bar chart, static position-averaging survey, **240-epoch Centimeter-Level RTK Baseline & Drift Oscilloscope** (cm/mm N/E scatter with CEP50/CEP95 rings, ΔN/ΔE/ΔU drift traces, RMS N/E/Up stats, pinnable custom reference via `rtk_set_ref` / `rtk_reset`, and `No Fix / 3D / WAAS / RTK Float / RTK Fix` transition strip), RTCM3 message counter table, and live NMEA/PAIR console (strictly DOM-only, zero external CDNs, compatible with both `:57019` and Hub `/svc/gpsview/`).
- **Operating Modes (Volatile RAM only — never writes flash / never sends `$PAIR513`):**
  - `waas` *(default)* — SBAS/WAAS differential corrections ON (`$PAIR410,1` + `$PAIR400,2`), RTCM3 OFF.
  - `standard` — Standalone GNSS, SBAS/RTCM3 OFF.
  - `rtk_msm4` / `rtk_msm7` / `rtk_base` — Enables AG3352Q binary RTCM3.2 raw pseudorange, carrier-phase, Doppler, and ephemeris output (`1074`/`1084`/`1094`/`1124`, `1077`/`1087`/`1097`/`1127`, `1005`/`1019`/`1020`/`1042`/`1046`) over `:57020` and direct browser `.rtcm3` capture download (`/api/rtcm/download`). Stopping `w1700k-gpsd` automatically restores `waas` mode.
- **RF Interference & Continuous Multi-Constellation L1 RF Waterfall:**
  - Continuous **1 Hz L1 AGC gain telemetry** (`$PAIR357,1` → `$PAIRAGC`, 0–63 dB sparkline + floor/delta summary).
  - Live **12-tone Active Interference Cancellation (AIC)** toggle (`$PAIR074`/`$PAIR075`).
  - On-demand **10-sweep L1 Jamming Spectrum Scanner** (`$PAIR392` → `$PAIRJAM`, 200 bins) **plus opt-in Continuous Multi-Band L1 Waterfall Rotation** (strictly OFF at boot; toggled via `POST /api/control {"jam_continuous": true|false, "jam_bands": [0,1,2], "jam_dwell_ms": 3000}`) switching `$PAIR392` directly across GPS L1 (`1575.42 MHz`, stride 10), GLONASS G1 (`~1602 MHz`, stride 5 + interleaved `$PAIRJAM,4` heartbeats), and BeiDou B1I (`1561.10 MHz`, stride 10) in scan mode and running `$PAIR004` hot-start nav/AGC recovery on stop or one-shot completion, storing 64 rolling sweeps/band in RAM (zero NAND writes) exposed via `GET /api/waterfall[?band=all|0|1|2&limit=64]` and live incremental `event: waterfall` SSE frames rendered on a split 3-band / single-band scrolling canvas with peak marker and AGC overlay.
- **Full AG3352Q hardware, pinout, 1PPS, `$PAIR`, and RTK reference:** see [ag3352.md](ag3352.md).

### HTTP/SSE Endpoints & Configuration (`/etc/w1700k/gpsview.conf`)

- `GET /` — Embedded GNSS Viewer, 3-Band L1 RF Waterfall & RTK Baseline Oscilloscope SPA.
- `GET /api/status`, `GET /api/waterfall[?band=all|0|1|2&limit=64]`, `GET /events` (SSE status + incremental `event: waterfall` sweep frames), `GET /api/rtcm/download[?seconds=N]`, `POST /api/control` (`mode`, `rate_ms`, `aic`, `jam_scan`, `jam_continuous`, `jam_bands`, `jam_dwell_ms`, `jam_waterfall_clear`, `rtk_set_ref`, `rtk_reset`, `reset_survey`, `refresh_info`).
- Config keys (`gpsview.conf`): `GPSVIEW_ENABLE=0`, `GPSVIEW_LISTEN=""`, `GPSVIEW_PORT=57019`, `GPSVIEW_RAW_PORT=57020`, `GPSVIEW_NMEA_PORT=57021`, `GPSVIEW_DEV=/dev/ttyS2`, `GPSVIEW_BAUD=921600`, `GPSVIEW_MODE=waas`, `GPSVIEW_RATE_MS=1000`, `GPSVIEW_EXTRA=""`.

---

## 6. ExpressLRS 2.4 GHz Sniffer (`services/elrs/`)

`w1700k-elrsd` passively monitors all **80 ExpressLRS 2.4 GHz ISM channels** (`2400.4–2479.4 MHz`, 1 MHz spacing, sync channel 40) simultaneously at **160 Msps** (`LO = 2437.9 MHz`) without requiring a binding phrase, serving a live Web SPA and SSE JSON stream on `http://10.77.0.1:57013/`.

### Protocol & DSP Capabilities

- **Supported Air Rates (ELRS 3.x & 4.x):**
  - **LoRa (`812.5 kHz` BW, DDC to `1.625 Msps`):** `L500`, `L333`, `L250`, `L150`, `L100`, `L50` (SF5–SF8, CR 4/6 & 4/8, OTA4 8-byte & OTA8 13-byte).
  - **FLRC (`650 kbps` GMSK, DDC to `2.600 Msps`):** `F1000`, `F500`, `D500`, `D250` (32-bit sync word + shared K=7 Viterbi decoder).
  - **Gemini Dual-Band Offset:** Aware of `(ch + 40) % 80` simultaneous diversity channels.
- **Blind Link Discovery & FHSS Locking (`proto.c`):** Recovers CRC-14 initial state via affine GF(2) inversion and runs a 32k/128k FHSS LCG seed search across observed hop deltas to lock active transmitters automatically, then reassembles StubbornReceiver **CRSF** and **MAVLink** telemetry frames.
- **Custom Interleaver/Whitening Tables:** `--li-table FILE` (`ELRS_LI_TABLE`) accepts empirical SX1280 CR/LI bit-permutation and whitening tables.
- **Load Shedding (`--mode all|tlm`, `--shed-ms 400`):** Automatically sheds high-rate RC packets to telemetry + sync + ~3 RC/s trickle on locked links when queue lag exceeds `ELRS_SHED_MS`.

### HTTP/SSE Endpoints & Configuration (`/etc/w1700k/elrs.conf`)

- `GET /` — Embedded ExpressLRS live tracker SPA (link table, hop spectrum, telemetry & RC channels, back-link to Control Hub).
- `GET /api/status` — Daemon state, RF/gain state, GPS status, burst/packet counters, and active links.
- `GET /events` — SSE JSON stream of decoded packets and link updates.
- `POST /api/control` — Runtime gain, filter, and mode controls.
- Config keys (`elrs.conf`): `ELRS_ENABLE=0`, `ELRS_PORT=57013`, `ELRS_RATE=160`, `ELRS_LO=2437.9e6`, `ELRS_GAIN=auto`, `ELRS_NOISE_DBM=-95`, `ELRS_MODE=tlm`, `ELRS_SHED_MS=400`, `ELRS_WORKERS=3`, `ELRS_PUMP_CPU=1`, `ELRS_GPS=1`, `ELRS_GPS_CLOCK=1`, `ELRS_GPS_BAUD=921600`, `ELRS_LI_TABLE=""`, `ELRS_EXTRA=""`.

---

## 7. nRF24 / ESB / XN297 Sniffer (`services/esb/`)

`w1700k-esbd` monitors all **126 nRF24 channels** (`2400–2525 MHz`, 1 MHz spacing — ISM 0–83 plus above-ISM 84–125) simultaneously at **160 Msps** (`ESB_BAND_MODE=wide`, `LO = 2462.5 MHz`, `ESB_FILTER=320` MHz analog filter default). It demodulates GFSK at **2 Mbps, 1 Mbps, and 250 kbps**, serving PCAP-over-IP on `TCP@10.77.0.1:57014`, a local zero-TCP-overhead Unix socket at `/tmp/esb.sock`, and a live Web SPA on `http://10.77.0.1:57015/`.

### OOB-Safe Adaptive Filter & `ESB_BAND_MODE` (`esb_band.c`)

- **Wide `320 MHz` Always-On Default (`ESB_BAND_MODE=wide`, `ESB_FILTER=320`):** Preserves the flat `320 MHz` MT7976 analog passband (`-0.8 dB` at `±80 MHz`) during unclipped wideband discovery so out-of-band ESB/ESB-Video cameras (`ch 84..125` at `2484–2525 MHz` and `<2400 MHz`) suffer zero skirt roll-off.
- **Clip-Triggered Adaptive `320 → 160 MHz`:** Compares time-domain ADC clips (`>= 7800`) against in-band `2400–2525 MHz` FFT energy. When clipping is proven out-of-band while in-band bins are unsaturated, steps `RF_FILTER` from `320 → 160 MHz` *before* stepping down LNA (`+14 dB` alias / `+10–16 dB` OOB rejection with LNA preserved at `(4,9)`), automatically recovering to `320 MHz` after `>= 8 s` sustained quiet at max gain (with exponential anti-flap backoff up to `60 s`, resetting after `15 s` clean at `320 MHz`).
- **Adaptive `--follow` In-Band Narrowing:** When `--follow` is locked onto confirmed channels whose maximum offset `max(|f_ch - LO|) <= 40 MHz` (`ch 23..102` at `LO = 2462.5 MHz`, `<-0.7 dB` ripple), temporarily narrows `RF_FILTER` to `160 MHz` and immediately reverts to `320 MHz` during full-band discovery windows (or whenever any tracked channel sits `> 40 MHz` from LO).
- **Opt-In Band Profiles (`--band-mode` / `ESB_BAND_MODE` / UI & Hub Config Drawer):**
  - `wide` *(default)*: `LO = 2462.5 MHz`, `RF_FILTER = 320 MHz`, full `ch 0..125`.
  - `ism`: `LO = 2442.5 MHz`, `RF_FILTER = 160 MHz`, ISM `ch 0..83` (`2400–2483 MHz`).
  - `oob`: `LO = 2505.0 MHz`, `RF_FILTER = 80 MHz`, above-ISM `ch 84..125` (`2484–2525 MHz`, pushing 2.4 GHz Wi-Fi/BLE into the analog stopband).
  - `sweep160`: 2-dwell `160 MHz`-filtered sweep alternating Dwell A (`LO = 2425.0 MHz`, `ch 0..70`) and Dwell B (`LO = 2495.0 MHz`, `ch 50..125`) via mid-stream `RF_TUNE` (default `350 ms` dwell, `--sweep-dwell-ms 100..2000`), holding on the target half-band whenever `--follow` locks onto one half-band.
- **Full `20..320 MHz` Analog Filter Control:** Both `--filter`, `POST /api/control`, Hub Config Drawer, and the ESB SPA expose all five MT7976 analog filter widths (`20`, `40`, `80`, `160`, `320 MHz`) plus an `Adaptive 320→160` toggle.
- **On-Demand Weak-Signal Focus / Target Lock (`esb_band.c`, `esb_ddc.c`, `esb_demod.c`, `esb_pipe.c`):** Preserves `ESB_BAND_MODE=wide`, `ESB_FILTER=320`, and `160 Msps` as the always-on unlocked default. When an operator clicks **Weak-Signal Lock** on a device in the ESB or ESB-Video SPA (or POSTs `{"focus_addr":"<hex>","focus_prefix_bits":38|40,"focus_mode":"auto|narrow|wide|off"}` to `POST /api/control`), `w1700k-esbd` locks onto the target and applies:
  - **Pre-ADC Narrowband Hardware Isolation:** Selects the narrowest hardware profile covering the target's observed channel span (including ISM, above-ISM `2484–2525 MHz`, or `<2400 MHz`): tight cluster (`span <= 16 MHz`) re-centers LO on the target (`+2.5 MHz` off DC for single-channel targets) with `RF_FILTER=20 MHz` (plus `ADIE_RCTRIM=31` on single-channel tight locks), `40 Msps`, and `open_db = 6.0 dB`; medium cluster (`17..36 MHz`) uses `RF_FILTER=40 MHz` + `80 Msps`; wideband FHSS (`span > 36 MHz`) stays at `160 Msps` (retaining `RF_FILTER=320 MHz` whenever observed hops span `> 80 MHz` so OOB hops suffer zero skirt loss) while dedicating workers to target-only heavy DSP. Unlocking (`focus_addr: ""` or `focus_mode: "off"`) or triggering the `15 s` silent-target watchdog in `auto` mode cleanly restores the exact pre-focus `band_mode`, `lo_hz`, `filter_mhz` (`320 MHz`), `rate_msps` (`160 Msps`), and calibrated `ADIE_RCTRIM`.
  - **Target-Only Heavy DSP Stack:** (1) **Cached-Steering 2-RX MMSE-IRC** `(R_I + σ²I)⁻¹ h_S` using clean-burst target steering vectors `h_S` (automatically invalidated on LO/rate changes) ahead of blind IRC fallback; (2) **Selective Baseband GFSK SIC** (`esb_demod_gfsk_sic()`) that reconstructs and subtracts strong co-channel non-target ESB packets at `8 Msps` (16-subblock non-coherent coarse timing + CFO acquisition, fractional-delay `BT=0.5` Gaussian pulse refinement, `>= 6 dB` energy-drop gate) before Pass-2 target demodulation; and (3) **Locked-Target Chase-3 (`M=16`)** strictly gated on the locked target's confirmed address (never creating new devices), tagging repaired packets `flags |= 0x40`. Exposes full `focus` state (`active`, `addr`, `prefix_bits`, `mode`, `profile`, `span_mhz`, `sic_attempts`, `sic_recovered`, `mmse_irc_used`, `chase3_repaired`) in `/api/status`.
- **10 Hz LPF-First Per-Chain Auto-Gain (`esb_band.c`, `esb_detect.c`, `firmware/radio/rfctl.c`):** Evaluates independent per-chain ADC peak/clip/hot metrics at `10 Hz` (`100 ms`) along a strictly monotonic 10-rung LPF-first ladder `(4,9) → (4,7) → (4,5) → (3,7) → (3,5) → (2,7) → (2,5) → (1,5) → (0,5) → (0,0)`, shedding `4..8 dB` via baseband LPF *before* stepping down the LNA (preserving receiver noise figure under moderate blockers), with 2-rung fast rail backoff, `2 s` quiet release with anti-flap backoff up to `8 s`, and per-chain `MT7996_PHY_RXGAIN(band, chain)` programming (`RF_GAIN_CHAIN` / `radio_gain_chain()`, transparently falling back to global `radio_gain()` on legacy WM firmware). Exposes `lna_ch`, `lpf_ch`, `per_chain_gain`, and `gain_steps` in `/api/status`.

### Real-Time ARM64 NEON DSP Pipeline

- **Wideband Burst Detector (`esb_detect.c`, `nice -10`):**
  - 256-pt radix-4/2 ARM64 NEON FFT (`625 kHz` bins, 4-term Blackman-Harris window, hoisted `len=8/16` twiddles) strided every 3 slices (`38.4 µs`/look, 26,042 looks/s) to sustain `slices_lost = 0` on one Cortex-A53 core.
  - Branchless NEON lower-quartile noise floor (`vrecpeq` reciprocal ratios, with `±2`-bin `busy[]` floor protection around strong `>+20 dB` carriers), conjugate spectral coherence IQ mirror rejection, per-channel local quiet-neighbor OS-CFAR floor-lift compensation (8 two-bin pairs spanning `±3.1..±7.5 MHz`, trimmed lowest-half mean gated by global `sr[4]` so localized interferers never penalize quiet channels), Wi-Fi broadband suppression (keeping active narrowband bursts alive at `+6 dB` above Wi-Fi), and `±2..±4 MHz` skirt-bypass detection (eliminating the old static `skirt_thr` blind swath by verifying local peaks and clean outer-bin energy past the 4-term Blackman-Harris mainlobe null, plus `esb_detect_set_tracked()` confirmed-channel awareness).
- **Multi-Worker DDC, Dual-RX MRC, Adaptive Hop-Follow & Protocol Scanner (`esb_pipe.c`, `esb_ddc.c`, `esb_demod.c`, `esb_proto.c`, default `ESB_WORKERS=3` at `nice 0`):**
  - **Dual-RX MRC, Blind 2-RX Orthogonal-Complement IRC (`w_⊥`) & 2-Channel Batching:** Defaults to coherent 2-path RX (`ESB_DUAL_RX=1`, `--dual-rx`; use `--single-rx` / `ESB_DUAL_RX=0` for 1-path mode), extracting overlapping 160 Msps channels in 2-channel batched passes with coherent Maximum Ratio Combining (`ESB_DDC_MRC`) and automatic single-path fast-path fallback on strong channels. When a dual-RX burst fails Pass 1 decode under strong/candidate interference (or decodes a strong `>= +16 dB` ESB interferer with residual energy hiding a weak co-channel target), `esb_pipe.c` selectively invokes **Blind 2-RX Orthogonal-Complement IRC (`ESB_DDC_IRC`, `esb_ddc_extract_irc()`)**—reusing cached 20 Msps CIC-8 buffers after MRC, solving the 2×2 Hermitian sample covariance `R = [[r00, r01], [r01*, r11]]` for dominant interferer vector `u_I`, projecting `y_⊥ = w_⊥^H [x0; x1]` with `w_⊥ = [-u_I1*, u_I0*]` (plus optional pre-burst covariance & regularized isotropic fallback), and retrying demod + CRC/Chase ONLY when dominant spatial interference and above-floor residual energy are present (backpressure-gated for zero buffer overruns). Exposes `irc_attempts` and `irc_recovered` in `/api/status` and replay summaries.
  - **Adaptive Hop-Follow:** Enabled by default (`ESB_FOLLOW=1`, `--follow`; disable with `--no-follow` / `ESB_FOLLOW=0`) to focus wideband burst detection onto confirmed FHSS hop tables while preserving discovery scans.
  - **DDC (`esb_ddc.c`):** Cached per-channel Q15 (`int16x8_t`) NEON fused 14-bit unpack + NCO mix + 15-tap CIC-2 (`/8`) to `20.0 Msps`, followed by a **64-tap symmetric linear-phase Q15 Kaiser (`fc = 1.15 MHz`, `β = 7.5`) 5:2 polyphase channel filter (`fir20`)** to exact **8.0 Msps** (`< 0.4 dB` passband ripple `0..700 kHz`, `>= 72 dB` stopband attenuation at `±2.0 MHz`, matching 32-tap Kaiser 5:4 resampling on 80/40 Msps, and exact `4 / 8 / 32` samples/symbol across 160, 80, and 40 Msps).
  - **Demodulator (`esb_demod.c`):** Single-pass NEON rational `atan2f` quadrature discriminator, noise-floor-anchored burst segmentation (`q_thr = 2.5 × p_min` anchored to measured DDC floor, `p_thr = max(2.0 × noise_floor, 0.08 × peak_p)` capped at `0.40 × peak_p`, with 1-block quiet-boundary guards preserving weak PA ramp-up preambles and CRC-16 tails), spike-immune outlier-trimmed 2-means FSK rail-midpoint CFO estimator, rate-matched complex Kaiser pre-discriminator LPF after CFO derotation for 1 Mbps (15-tap, `fc = 650 kHz`, `ENBW = 1007 kHz`) and 250 kbps (31-tap, `fc = 360 kHz`, `ENBW = 545 kHz`, preserving full `±160 kHz` nRF24 deviation + residual CFO margin), full-symbol Gaussian matched-filter slicing (`[0.15, 0.35, 0.35, 0.15]` at 2M, 8-tap at 1M, 32-tap at 250k) with Gardner zero-crossing timing recovery, click-aware soft LLRs (`clamp(sym) × sqrt(pwr_sym)`), and a **selective 4-State GFSK Viterbi MLSE + Preamble/Address-Aided CFO Refinement retry** (`esb_demod_refine_cfo()` + `esb_demod_mlse4()`, exact `BT=0.5` 3-symbol phase templates, Per-Survivor Phase+Frequency tracking, 32-bit sliding-window traceback, and 2-step SOVA LLRs) triggered strictly on failed bursts when confirmed devices exist at that rate (backpressure-gated, zero false devices; exposes `mlse_attempts` and `mlse_recovered` in `/api/status` and replay summaries).
  - **Protocol Scanner & Known-Address Chase-1/2 (`esb_proto.c`, `esb_track.c`):** Pre-packed 8-phase byte-table CRC-16/CCITT (`0x1021`, init `0xFFFF`) and CRC-8 (`0x07`, init `0xFF`), plus an L1-resident `syn16[352]` CRC-16 syndrome table for known-address soft-sync rescue strictly restricted to already-confirmed 4–5 byte CRC-16 devices (zero false devices):
    - **Preamble-Damaged Packet 0 Rescue & Chase-1/2 CRC-16:** Matches confirmed device addresses via a 40-bit shift register (`Hamming = 0` exact on 4B/5B; `Hamming <= 1` on 5B) without requiring an intact 8-bit preamble (rescuing PA-ramp-corrupted Packet 0 on both ESB and 257-bit video bursts), and repairs 1-bit (`12` checks) or 2-bit (`66` checks) errors across the `M = 12` lowest-confidence LLRs (including PCF length and 5B address bit flips) with full post-repair CRC-16 re-verification. Repaired packets set PCAP `flags |= 0x40` and increment `chase1_repaired`, `chase2_repaired`, and `preamble_rescued` in `/api/status` and replay summaries.
    - **Enhanced ShockBurst (ESB):** 3–5 byte address, 9-bit PCF (`len`, `PID`, `NO_ACK`), 0–32 byte payload, CRC-16 or CRC-8.
    - **Extended 9-bit / 257-bit Video ShockBurst (`esb9`, PCAP `flags=0x33`):** 5-byte address, 9-bit header (`MSB=1` + 8-bit `seq8`), 31-byte payload (`257` bits + CRC-16-CCITT), emitted losslessly as `payload_len=32` (`payload[0]=seq8`, `payload[1..31]=data`). Includes 48-bit known-address follow-on preamble recovery for back-to-back video bursts.
    - **Legacy ShockBurst:** No PCF, 0–32 byte payload and 0-byte ACKs (`ESB_LEGACY=1` by default), with 7-bit preamble-shift lookahead, 3-byte preamble-bleed suppression inside 5-byte bursts, and burst-end validation.
    - **XN297 / XN297-Enhanced:** 24-bit `0x71 0x0F 0x55` preamble, 42-byte descrambler, bit-reversed payloads, configurable `--xn297-crc-init` (`0xB5D2`) and `--xn297-xorout`.
- **Ordering, Shadow Suppression & Priority Queue (`esb_track.c`, `esb_pipe.c`):**
  - Suppresses `s=1..19` preamble-shift shadows (including 1–2 bit RF-error variants while preserving byte-aligned sibling pipes) from device tables and PCAP/SSE streams.
  - Watermark-ordered reorder buffer (`REORDER_MAX = 2048`) guarantees strictly non-decreasing capture timestamps across parallel workers; 512-entry 4-way set-associative cache (`100 µs` window) deduplicates burst-split overlaps (`--max-burst-us 3800`, `~192 µs` overlap).
  - Two-tier priority burst queue (`q_hi` / `q_lo` at `7:1` arbitration, `32 ms` `q_lo` expiry, `>= 2%` productive & `--follow` yield retention, unconfirmed CRC-16 `dead_ch` exemption, zero `dead_ch` drops while workers are idle `q_tot < 4`, `1-in-2` probing on `>= 0.5 ms` narrowband bursts under moderate load, and `+9/+12 dB` fresh-channel promotion) keeps weak and intermittent transmitters discoverable without starving high-yield video streams under heavy 2.4 GHz BLE/Wi-Fi traffic.

### Live Endpoints, Wireshark & Configuration (`/etc/w1700k/esb.conf`)

| Endpoint | Description |
| --- | --- |
| `http://10.77.0.1:57015/` | Web SPA: 126-channel heatmap, confirmed device table with per-device **Weak-Signal Lock** toggle + focus banner, live controls (`Payloads`, `XN297`, `Legacy`, `CRC-8`, `Gain`, `Band`, `Filter 20–320 MHz`, `Adaptive 320→160`), pipeline & OOB-clip counters |
| `TCP@10.77.0.1:57014` & `unix:///tmp/esb.sock` | Classic PCAP stream (`DLT_USER0 = 147`) with 18-byte ESB pseudo-header (`version`, `channel`, `addr_len`, `flags`, `pid`, `rssi`, `noise`, `rate_code`, `crc`, `payload_len`, `addr[5]`, `ext9`) + payload |
| `GET /api/status`, `GET /api/devices`, `POST /api/control`, `GET /events` | JSON status (including `focus` lock/DSP telemetry), device list, live runtime controls (`band_mode`, `filter_mhz`, `adaptive_filter`, `gain`, `focus_addr`, `focus_prefix_bits`, `focus_mode`, `focus_timeout_s`, protocol flags), and SSE packet stream (API endpoint) |

Load the bundled Wireshark dissector [`services/esb/tools/esb.lua`](../services/esb/tools/esb.lua):

```sh
wireshark -X lua_script:services/esb/tools/esb.lua -k -i TCP@10.77.0.1:57014
```

Config keys (`esb.conf`): `ESB_ENABLE=0`, `ESB_PORT=57014`, `ESB_PCAP_UNIX=/tmp/esb.sock`, `ESB_HTTP_PORT=57015`, `ESB_RATE=160`, `ESB_BAND_MODE=wide`, `ESB_LO=2462.5e6`, `ESB_FILTER=320`, `ESB_CHANNELS=all`, `ESB_RATES=all`, `ESB_GAIN=auto`, `ESB_NOISE_DBM=-95`, `ESB_WORKERS=3`, `ESB_PUMP_CPU=1`, `ESB_DUAL_RX=1`, `ESB_FOLLOW=1`, `ESB_PAYLOADS=1`, `ESB_XN297=0`, `ESB_LEGACY=1`, `ESB_CRC8=0`, `ESB_GPS=1`, `ESB_GPS_BAUD=921600`, `ESB_GPS_CLOCK=1` (plus optional `ESB_ADAPTIVE_FILTER=1`, `ESB_SWEEP_DWELL_MS=350`).

---

## 8. ESB Video Transmitter Monitor (`services/esb-video/`)

`w1700k-esb-videod` is an optional, selectable companion service (disabled at boot, toggled from the Control Hub or `w1700k-esb-video start`) written in native C11 with zero external dependencies and an embedded zero-CDN HTML/JS/CSS SPA (`services/esb-video/web/index.html`). It connects locally to `w1700k-esbd` over `unix:///tmp/esb.sock` (eliminating kernel TCP overhead) and serves a live video wall and FHSS telemetry dashboard on `http://10.77.0.1:57017/`.

### Video Classification & 4:2:0 JPEG Reconstruction

- **Device Grouping & Confidence Scoring (`src/esbv_classifier.c`):** Coalesces 4-pipe `/38` sequential LSB address rotations (e.g., `56:95:a9:a9:cc..cf`), suppresses preamble-shift ghost aliases, detects bimodal RSSI peers, and scores transmitters on near-MTU payloads (`>= 24 B`), `NO_ACK` / raw ShockBurst framing, multi-channel FHSS hopping, high sustained packet rate (`>= 12 pps`), and video frame signatures, filtering out low-rate HID peripherals and isolated CRC collisions.
  - **`2 pps` Weak-Signal JPEG Marker Bypass:** Lowers the rate gate from `12.0 pps` to `2.0 pps` once a device has `>= 2` verified JPEG framing marker packets (`video_start` `5a5a5a5a`, `video_rst` `FF D0..D7`, or `video_eoi` `FF D9`), surfacing distant weak-signal cameras while rejecting sparse non-video 32B ShockBurst bursts (`video_burst`), HID, and noise.
- **Dual-Anchor 4:2:0 JPEG Decoder & Selective ARQ Harvester (`src/esbv_jpeg.c`, `src/esbv_video.c`):**
  - Reconstructs `480×272` (17 MCU rows) YCbCr 4:2:0 JPEG streams from `1..254` sequenced `0x33` (and legacy 1-bit shifted `0x11`) packets and handles the `254 -> 1` TDM audio/control slot cleanly (`shortTDMFrame`, `wrapUnverified`, `pastExpectedEnd`).
  - **Selective ARQ Retransmission Harvester:** Harvests camera Selective ARQ retransmissions both mid-frame (without aborting the active frame) and inside an `18 ms` post-EOI pending window to fill unique missing sequence holes in the frame buffer (skipping duplicates, interior `FF D9` payloads, and multi-cycle ambiguous wire sequences on `>254`-packet frames). Every repaired row is validated through `esbv_count_clean_mcus_420` (exact 30-MCU Annex K Huffman check) or `esbv_validate_jpeg_scan` before updating the slice cache, exposing `arq_recovered_packets` and `arq_repaired_frames` in `/api/snapshot` and an `ARQ +N` badge on the video wall.
  - **`0x40` (`FlagRepaired`) Chase-3 Huffman MCU Validation & Weak-Signal Lock Relay:** Recognizes `flags & 0x40` repaired packets from `w1700k-esbd` and forces every frame containing repaired slots through exact 4:2:0 Annex K Huffman MCU validation (`esbv_count_clean_mcus_420`, bypassing both lossless and idle-viewer fast paths); only clean complete rows enter `slice_cache` (incrementing `chase3_accepted`), while bad bit-flips are discarded cleanly without corrupting the frame (incrementing `chase3_rejected`, rendered as a `Chase-3 +N` badge). Each video tile and device row also provides a one-click **Weak-Signal Lock** button backed by `GET/POST /api/focus` (which strictly relays to loopback `127.0.0.1:57015` or the daemon's own bound local IPv4 address for SSRF safety and Hub `/svc/esb-video/` reverse-proxy compatibility).
  - Tracks dynamic per-frame DQT quantization changes and performs pure-C11 DCT-domain DQT transcoding on persisted clean rows (zero `libjpeg` dependency) so frames stay seamless across bitrate transitions and custom geometry/quality presets.
  - Uses adaptive `effMinRowBytes`, Annex K Huffman MCU validation, clean-row protection, and lossless bit-level MCU prefix splicing (`esbv_splice_mcus_420`) to prevent torn RF packets from overwriting already-decoded rows.
  - **Idle-Viewer Fast Path:** Skips JPEG stitching when 0 MJPEG viewers are connected, keeping a 3-frame `idlePending` ring that materializes lazily on demand when a viewer subscribes or fetches a snapshot.
- **ESB TDM Audio (`254 -> 1` / `A5A5A5A5`) & 2.4 GHz GFSK Audio Inspector/Decoder (`src/esbv_audio.c`):**
  - Captures non-video TDM audio bursts interleaved alongside 4:2:0 JPEG video streams (`A5A5A5A5` audio slot markers + continuation packets wrapping across `254 -> 1`, out-of-band `seq == 0`/`255` non-JPEG TDM slots, and non-JPEG FHSS media subframes) as well as standalone 2.4 GHz GFSK ESB audio streams (nRF24/nRF52/BK2425 with automatic 1-byte monotonic sequence header detection, while filtering out HID, ACK, empty, and FHSS padding packets and keeping JPEG video decoding completely untouched).
  - Pure native C11 decoders for `ima_adpcm` (4-bit DVI/IMA), `pcm_u8`, `pcm_s8`, `pcm_s16le`, `ulaw` (G.711 μ-law), and `alaw` (G.711 A-law) with waveform-smoothness + DC-centeredness + anti-clipping `auto` codec detection (`codec_guess` + confidence %), bounded 512-packet per-stream ring buffers (up to 16 streams with LRU eviction), payload length histograms (`0..32+ B`), rolling 2 s packet/byte rate, and live RMS/dBFS/peak level meters.
  - Exposes `GET /api/audio` (plus embedded `"audio"` object in `/api/snapshot`) and `GET /api/audio/pcm?stream=<id>&codec=auto|ima_adpcm|pcm_u8|pcm_s8|pcm_s16le|ulaw|alaw&rate=8000&hdr_skip=auto|0..8&format=pcm|wav[&since=<seq>][&live=1]` (supporting one-shot/delta `audio/L16`, playable RIFF `audio/wav` downloads, and non-blocking `live=1` streaming), paired with per-tile Audio/Mute controls, live level meters, and a dedicated Audio Inspector panel in `web/index.html` using pure WebAudio (`AudioContext` + scheduled `AudioBufferSourceNode` over plain HTTP via relative `./api/audio/pcm`, compatible with both `:57017` and Hub `/svc/esb-video/`).

### CLI Flags, API & Footprint

| Flag | Default | Description |
| --- | --- | --- |
| `-source` | `10.77.0.1:57014` | Upstream PCAP ESB source (`host:port` TCP or `unix:///path`; `esb-video.conf` sets `unix:///tmp/esb.sock`) |
| `-listen` | `:8080` | HTTP listen address (`esb-video.conf` sets `10.77.0.1:57017`) |
| `-status-file` | `""` | Periodic atomic JSON status file for `w1700k-hubd` |
| `-pcap-file` | `""` | Replay a local `.pcap` capture file offline |
| `-web-dir` | `""` | Serve SPA files from disk instead of the embedded `web/index.html` |
| `-esb-control` | `127.0.0.1:57015` | Loopback/local `w1700k-esbd` HTTP control target for `GET/POST /api/focus` relay (non-local hosts rejected with exit code `2`) |
| `-min-payload`, `-min-packets`, `-min-confidence` | `24`, `5`, `50` | Heuristic classification thresholds |

**HTTP Endpoints:** `GET /api/health`, `GET /api/snapshot[?all=true]`, `GET /api/devices[?all=true]`, `GET /api/packets[?device_id=...&limit=100&all=true]`, `GET /api/audio`, `GET /api/audio/pcm?stream=...[&codec=...&rate=...&hdr_skip=...&format=pcm|wav&since=...&live=1]`, `GET /api/stream[?all=true]` (SSE), `GET /api/video/mjpg?device_id=...` (MJPEG), `GET /api/video/frame.jpg?device_id=...` (JPEG snapshot), `GET/POST /api/focus` (local Focus Lock relay to `w1700k-esbd`), `POST /api/reset`.

> **Rootfs Footprint:** As a static stripped ARM64 musl C11 binary (~264 KiB uncompressed / ~107 KiB xz SquashFS, down from ~6.5 MiB Go + Angular), `w1700k-esb-videod` requires no Go, Node.js, or UPX build tools and leaves ample SquashFS headroom for automatic transactional OTA rollback on both W25N04KV and W25N04LV units.

---

## 9. DJI OcuSync DroneID Tracker (`services/droneid/`)

`w1700k-droneidd` passively captures and decodes DJI OcuSync RemoteID (DroneID) OFDM broadcasts on **2.4 GHz** (`DRONEID_BAND=0`, default `LO = 2442 MHz`) or **5.8 GHz** (`DRONEID_BAND=1`, default `LO = 5785 MHz`) at **160 Msps**, serving a live radar map & telemetry SPA on `http://10.77.0.1:57016/`.

### PHY, Turbo & DUML Pipeline

- **Burst Detector & Link Classifier (`did_detect.c`):** Detects 10 MHz / 550–750 µs OFDM DroneID frames and classifies passive RF state into `ambient`, `controller_only` (1.4–2 MHz narrowband FHSS C2 without an active aircraft downlink), or `linked` (wideband OFDM downlink / decoded DroneID).
- **DDC & OFDM Receiver (`did_ddc.c`, `did_ofdm.c`):** Extracts 10 MHz bursts to `15.36 Msps` baseband (`1024`-pt FFT, `15 kHz` subcarrier spacing, 600 active data subcarriers, 8- or 9-symbol frames), performs Zadoff-Chu timing/CFO synchronization (`ZC600` on symbol 4, `ZC147` on symbol 6), MRC channel equalization, and Gold descrambling (`c_init = 0x12345678`).
- **3GPP LTE Turbo Decoder (`did_turbo.c`):** Fast hard-decision systematic check followed by iterative max-log-MAP Turbo decoding (`K = 1408` bits, `f1 = 43`, `f2 = 88`, configurable `--turbo-iters 8`) per 3GPP TS 36.212.
- **DUML Parser (`did_duml.c`):** Validates CRC-16/KERMIT (`poly 0x1021`, init `0x3692`) over the 91-byte FlightRegInfo payload and extracts aircraft serial, product type, UUID, GPS lat/lon, MSL altitude, height above takeoff, N/E/U velocities, heading/yaw, motor/in-air/private-mode state flags, pilot/app coordinates, and takeoff/home coordinates.

### HTTP/SSE Endpoints & Configuration (`/etc/w1700k/droneid.conf`)

- `GET /` — Embedded radar & aircraft telemetry SPA.
- `GET /api/status`, `GET /api/drones`, `GET /events` (SSE), `POST /api/control` (live band/gain/filter controls).
- Config keys (`droneid.conf`): `DRONEID_ENABLE=0`, `DRONEID_PORT=57016`, `DRONEID_BAND=auto` (auto-hops 2.4 & 5.8 GHz; set `0` for 2.4 GHz or `1` for 5.8 GHz), `DRONEID_RATE=160`, `DRONEID_LO` (blank = band default), `DRONEID_FILTER=320`, `DRONEID_GAIN=auto`, `DRONEID_NOISE_DBM=-95`, `DRONEID_ICFO_BINS=10`, `DRONEID_TURBO_ITERS=8`, `DRONEID_WORKERS=3`, `DRONEID_PUMP_CPU=1`, `DRONEID_GPS=1`, `DRONEID_GPS_BAUD=921600`, `DRONEID_GPS_CLOCK=1`.

---

## 10. On-Unit RF Spectrum & Waterfall Analyzer (`services/spectrum/`)

![On-Unit RF Spectrum Analyzer SPA](images/ui-spectrum.png)

`w1700k-specd` is a low-CPU, viewer-gated multi-band ICAP0 snapshot spectrum analyzer and scrolling waterfall SPA served directly from the unit on `http://10.77.0.1:57022/` over standard 1 GbE Ethernet.

### Capture, DSP & Viewer-Gated Operation

- **Multi-Band Snapshot Sweeper (`spec_capture.c`):** Captures locked-WM one-shot ICAP0 SYSRAM snapshots across selectable **2.4 GHz** (`2400–2496 MHz`, 160 Msps single step), **5 GHz** (`5150–5895 MHz`, 320 Msps stitched steps), and **6 GHz** (`5925–7125 MHz`, 320 Msps stitched steps) bands (up to 2048 contiguous path-0 samples per trigger across 2 SYSRAM pages, using 127-word packed CTL + `W1700K_SDR_READ_MEM` readback).
- **7-Level Performance Slider & Multi-Core Pipeline (`spec_dsp.c`, `main.c`):** Scales cleanly from Level **1 (Eco)** — the original low-CPU default (`256`-pt Hann FFT, `5 Hz`, `2×` avg, `154/300/300` bins, 1 core) — through **2 (Light)**, **3 (Balanced)**, **4 (Detailed)**, **5 (High)**, **6 (Ultra)**, up to Level **7 (Max)** (`2048`-pt FFT, `1200` bins/band, uncapped sweep rate, 4-core capture/DSP pipeline where Core 0 runs continuous back-to-back radio captures while Cores 1–3 concurrently compute per-frequency FFTs, stitching, quantization, and SSE broadcast).
- **GPU-Accelerated WebUI & Compact SSE (`/events?fmt=b64`):** Uses base64-encoded quantized frames (~64% smaller than JSON arrays), GPU `drawImage` waterfall scrolling with 1-row texture uploads, cached grid canvases, pixel-column max-hold decimation, and throttled DOM updates for smooth multi-band rendering. Plain `GET /events` remains JSON-array compatible.
- **Zero-CPU Idle Gating:** Automatically sleeps at ~0% CPU when no browser viewer is connected to `/events`, waking on demand when the SPA opens.
- **Per-Band Absolute dBm Calibration (`cal.h` / `cal.c`):** Automatically loads an optional `cal.json` profile (`--cal PATH` / `SPECTRUM_CAL`, `W1700K_CAL_PATH`, `/etc/w1700k/cal.json`, or `/run/w1700k-cal.json`; never mounts `/durable`) and precomputes a cached per-bin `dbfs_to_dbm` offset table only on startup, gain change, or performance-profile change (0% sweep-loop lookup overhead). Under manual `LNA,LPF` gain, shifts spectrum bins, `peak_db`, and `floor_db` into absolute `dBm`, exposes `"calibrated": true|false`, `"cal_loaded"`, `"cal_path"`, and `"unit": "dBm"|"dBFS"` in `/api/status` and SSE frames, and displays a **`dBm (cal)`** vs **`dBFS`** / **`dBFS (AGC)`** badge in the SPA. Under hardware `AGC` or when no profile is installed, transparently falls back to uncalibrated `dBFS`. Generate, validate, or simulate profiles on the host with `uv run tools/rfbench/calibrate.py --ref-dbm -40 --bands 0,1,2 --out cal.json --verify [--simulate | --install]`.
- **Click-to-Demodulate ("Spectrum-to-Service") Handoff:** Clicking any frequency on the spectrum or waterfall canvas pins a selection crosshair and opens a contextual **Inspect / Demodulate** action bar listing compatible demodulators for that band (`2400–2484 MHz`: Sniffer, ELRS, ESB wide, DroneID 2.4G, Radar 2.4G, SDR; `2484–2525 MHz` / `2350–2400 MHz`: ESB OOB/wide, SDR; `5150–5895 MHz`: Sniffer, DroneID 5.8G, Radar 5G, SDR; `5925–7125 MHz`: Sniffer 6G, Radar 6G, SDR). Selecting a target posts validated overrides to Hub `POST /api/handoff` (`../../api/handoff` behind `/svc/spectrum/` or direct Hub origin) and redirects straight into the target SPA after `<200 ms` warm-radio handoff.

### HTTP/SSE Endpoints & Configuration (`/etc/w1700k/spectrum.conf`)

- `GET /` — Embedded multi-band spectrum & waterfall SPA with live 1–7 performance slider.
- `GET /api/status`, `GET /events` (SSE), `POST /api/control` (live band selection, `perf` 1..7 profile, sweep `rate_hz` `0` max or `1..60`, `avg_blocks` `1|2|4`, `gain` / AGC, `paused`).
- Config keys (`spectrum.conf`): `SPECTRUM_ENABLE=0`, `SPECTRUM_LISTEN` (blank = `10.77.0.1`), `SPECTRUM_PORT=57022`, `SPECTRUM_BANDS=2g4` (`2g4`, `5g`, `6g`, comma-separated, `all`, or bitmask `1..7`), `SPECTRUM_PERF=1` (`1..7`), `SPECTRUM_RATE=5` (`0` = uncapped max or `1..60`, blank = profile default), `SPECTRUM_AVG=2` (`1`, `2`, or `4`, blank = profile default), `SPECTRUM_GAIN=agc` (or `LNA,LPF`), `SPECTRUM_CAL` (optional explicit `cal.json` path), `SPECTRUM_EXTRA`.

---

## 11. Wi-Fi / OFDM Micro-Doppler Radar & PC1 Vitals (`services/radar/`)

`w1700k-radard` is an on-unit passive Wi-Fi/OFDM micro-Doppler motion sensing and quiet-room vitals daemon (`RADAR_ENABLE=0` at boot, launched from the Control Hub or `w1700k-radar start`) serving a live Web SPA and 10 Hz SSE stream on `http://10.77.0.1:57023/`.

### Coherent Dual-RX CSI & Signal Processing

- **40 Msps Dual-RX Capture & 802.11 L-LTF CSI Extraction (`radar_csi.c`):** Captures coherent 2-path (`RX0`/`RX1`) 40 Msps IQ on any 2.4 GHz (ch 1–14), 5 GHz (ch 32–177), or 6 GHz (ch 1–233) Wi-Fi channel, decimates to 20 Msps via a NEON 15-tap half-band FIR, runs Schmidl-Cox L-STF detection + matched-filter L-LTF extraction across all 52 subcarriers (`k = -26..-1, +1..+26`), decodes L-SIG + legacy MAC transmitter addresses (TA), and separates fixed-steering Beacons from data/MU-MIMO frames.
- **Coherent CSI Ratio, Irregular-Time NUFFT & Hampel Filtering (`radar_doppler.c`):** Cancels common TX/RX LO phase and timing jitter via `H1 * conj(H0) / (|H0|^2 + reg)`, runs a direct irregular-time complex DFT (NUFFT) over exact packet timestamps with Hampel outlier rejection and SNR-aware adaptive floor tracking to classify `STILL`, `MICRO`, `MOTION`, and `ACTIVE` states with signed radial Doppler velocity (`Hz` and `m/s`).
- **Sensing Modes (`--mode detail|range`, `RADAR_MODE`):**
  - **Detail (`detail`, default):** Locks onto the best local fixed-steering AP for close micro-motion sensing plus 104-dim PC1 vitals — resting respiration (`5.4–34.8 BPM` over a 16 s window with a 5 s breath-hold gate, plus sign-stabilized live `breath_wave` in `[-1, +1]` driving the scrolling chest-respiration oscilloscope gated to `6–30 BPM` by SNR/stillness) and resting heart rate (`48–118 BPM` high-pass `>0.75 Hz` PC1 under clean `STILL` high-SNR lock).
  - **Range (`range`):** Automatically selects up to 6 spatially diverse physical AP Beacons (deduplicating co-located multi-SSID VAPs), runs coarse broad-area motion tracking with coincidence fusion (`QUIET`, `SECTOR`, `LOCAL (k/N APs)`), aligns the Doppler spectrogram to the hottest active corridor, and renders a live multi-AP spatial phase map alongside the interactive room floorplan in the WebUI (with `Channel / Mode` and `Coverage` metrics on the Hub card).
- **Interactive "Through-Wall" CSI Room Floorplan, Respiration Oscilloscope & Acoustic Doppler Sonar (`web/index.html`):**
  - **Interactive Room Floorplan:** Drag the W1700K receiver anchor, draw/undo/clear room wall segments, and drag/pin detected AP transmitters onto a 2D blueprint canvas (unpinned APs auto-place cleanly around the perimeter). Renders live AP↔W1700K first-Fresnel-zone corridors with real-time heat intensity, Doppler-directed traveling motion ripples, and wall-crossing highlights in both Detail and Range modes. Persists strictly in browser `localStorage` (`w1700k_radar_floorplan_v1`) with client-side JSON export/import and Reset — zero unit NAND writes.
  - **Chest-Respiration Oscilloscope:** Real-time 16 s scrolling waveform driven by `w1700k-radard`'s sign-stabilized PC1 `breath_wave` (with browser CSI fallback) and an SNR/stillness-gated `6–30 BPM` readout (`LOCKED` / `ACQUIRING` / `MOTION HOLD` / `LOW SNR` / `RANGE MODE`) so motion bursts never show bogus BPM.
  - **Opt-In Acoustic Doppler Proximity Sonar (WebAudio):** Strictly muted by default; user-gesture-unlocked WebAudio synthesizer offering **Pulse Ping** and **Continuous Tone** modes with pitch/cadence/gain driven by real-time motion score and signed Doppler shift, volume slider, and clean silence on mute, SSE disconnect, or stale streams.

### HTTP/SSE Endpoints & Configuration (`/etc/w1700k/radar.conf`)

- `GET /` — Embedded interactive CSI room floorplan & Fresnel corridor canvas, chest-respiration oscilloscope, opt-in WebAudio Doppler sonar, signed Micro-Doppler Spectrogram, waterfall, motion timeline, Detail/Range mode switcher, 52-subcarrier CSI / multi-AP spatial phase map, vitals cards, and clickable illuminator table SPA (zero external CDNs, strictly relative `./` endpoints compatible with both `:57023` and Hub `/svc/radar/`).
- `GET /api/status`, `GET /events` (10 Hz SSE), `POST /api/control` (live `band`, `channel`, `sense_mode`, `doppler_span_hz`, `csi_mode`, `sensitivity`, `target_source_id`, `gain_auto`/`lna`/`lpf`, `reset`).
- Config keys (`radar.conf`): `RADAR_ENABLE=0`, `RADAR_LISTEN=""`, `RADAR_PORT=57023`, `RADAR_BAND=5g`, `RADAR_CHANNEL=36`, `RADAR_MODE=detail`, `RADAR_DUAL_RX=1`, `RADAR_DOPPLER_SPAN=25`, `RADAR_SENSITIVITY=1.0`, `RADAR_GAIN=auto`, `RADAR_EXTRA=""`.

---

## 12. Full-Duplex 3-Band TX SDR (`services/tx/`, Opt-In `--with-tx`)

Included in unit images **only** when built with `--with-tx` (or `W1700K_TX=1`); completely omitted from the default receive-only image. Even when installed, `TX_ENABLE=0` keeps the daemon stopped on boot and `TX_MODE=loopback` keeps all external PAs/FEMs strictly OFF.

- **Binary & Firmware:** `services/tx/build.py` compiles the RV32 DSP TX kernel (`dsp_tx.bin`, 7.1 KiB) and WM `MEM_DMA` helper (`wm_helper.bin`, 980 B) into C headers and embeds them into a single static `w1700k-txd` binary (`/usr/sbin/w1700k-txd`).
- **Service Wrapper & Config:** `/usr/sbin/w1700k-tx` (`start|stop|status|args|bench|autocal|vna|radar|relay|tx|bringup|serve`) and `/etc/w1700k/tx.conf` (`TX_ENABLE=0`, `TX_BAND=0`, `TX_MODE=loopback`, `TX_IQ_PORT=7701`, `TX_CTL_PORT=7702`).
- **Network API & Hub Tile:** `w1700k-tx start` stops any active RX service and runs a two-thread server: a dedicated TX IQ feeder thread on **TCP/UDP `:7701`** (raw `cs8` / `cs16` / `cf32` complex IQ stream, using `W1700K_SDR_STREAM_TX` + WM DMA bridge when available with seamless `CTL`+`MEM_DMA` fallback) and a dedicated JSON control/RX thread on **TCP `:7702`** (`config`, `tone`, `gfsk`, `lora`, `rx_cap`, `status`, `stop`). On `--with-tx` images, `w1700k-hubd` dynamically exposes a TX control tile with a prominent `INTERLOCK: LOOPBACK · ePA OFF (0 mW external)` badge and copyable SoapySDR arg string (completely hidden on RX-only images). `w1700k-tx stop` halts the daemon and disarms all 3 bands cleanly.
- Full hardware architecture, benchmarks (`17.78 Msps` DSP TX, `857 MB/s` MEM_DMA), closed-loop autocal, VNA, FMCW radar, and cross-band relay details are in [tx-sdr.md](tx-sdr.md).

---

## 13. Building & Offline Replay on Host

Every service builds natively on the host for offline IQ/PCAP replay and testing:

```sh
# Build host binaries for RX services (add `tx` or `--with-tx` for w1700k-txd):
uv run build.py sniffer sigwatch gps spectrum radar elrs esb esb-video droneid hub
uv run build.py tx

# Replay raw MT7996 14-bit (default), --ci16 (sdr-recv), or --cf32 captures:
services/sniffer/build/host/w1700k-sniffd --replay capture.ci16 --ci16 --rate 160 --lo 2442e6 --write out.pcapng
services/elrs/build/host/w1700k-elrsd --replay capture.ci16 --ci16 --rate 160 --lo 2437.9e6
services/esb/build/host/w1700k-esbd --replay capture.ci16 --ci16 --rate 160 --lo 2462.5e6 --legacy --write out.pcap
services/esb-video/build/host/w1700k-esb-videod -pcap-file out.pcap -listen :57017
services/droneid/build/host/w1700k-droneidd --replay capture.ci16 --ci16 --rate 160 --lo 2442e6
services/radar/build/host/w1700k-radard --band 5g --channel 36 --replay capture.cf32 --replay-dual
```

To build static ARM64 unit binaries and pack them into `rootfs.squashfs`:

```sh
uv run build.py sdr rootfs images             # RX-only image (default, no TX)
uv run build.py sdr rootfs images --with-tx   # full-duplex image including w1700k-txd / w1700k-tx
```
