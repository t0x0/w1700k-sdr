# The front LED

The unit's front status LED says what the receiver is doing, so that setting it up and using it
needs no screen. It is four emitters behind one lens (red, green, blue, white), each dimmed
separately, driven by `w1700k-led` on the unit from the moment it has booted.

## Legend

| | What you see | What it means |
| --- | --- | --- |
| <img src="images/led/loader.svg" width="48" height="20" alt="white, then red"> | White for a moment, then steady red | The loader and the kernel, before our software runs. Steady red that never changes: the unit did not finish booting, or `w1700k-led` is not running. |
| <img src="images/led/start.svg" width="48" height="20" alt="every colour once, out of the dark"> | The colours of the rainbow once round, brightening out of the dark (3 s) | Starting: the unit has booted and the LED is ours from here on. |
| <img src="images/led/no-link.svg" width="48" height="20" alt="yellow, breathing"> | **Yellow, breathing slowly** | No link on the stream port: no cable, or nothing at the far end. Also while the two ends agree on a speed after the unit starts: about 6 s, or about 18 s where the far end offers 10 Gbit/s and cannot train at it. |
| <img src="images/led/idle.svg" width="48" height="20" alt="white, brightening"> | **White, brightening** from low to full over six seconds, then steady | Powered and reachable, the stream port linked; the radio is not loaded, or is being loaded. |
| <img src="images/led/ready.svg" width="48" height="20" alt="green"> | **Green, steady** | Ready: the radio is loaded and tuned, and not streaming. |
| <img src="images/led/rates.svg" width="48" height="20" alt="cyan, blue, magenta"> | **Cyan**, **blue** or **magenta** | Streaming at 40, 80 or 160 Msps. |
| <img src="images/led/rainbow.svg" width="48" height="20" alt="every colour in turn"> | **The rainbow**, every colour in turn, once round in six seconds | Streaming at 320 Msps: everything the receiver has. |
| <img src="images/led/steady.svg" width="48" height="20" alt="steady"> | … at a **steady** brightness | Every sample is carried bit for bit (raw or packed, lossless). |
| <img src="images/led/breathing.svg" width="48" height="20" alt="breathing"> | … **breathing** | The samples are reduced to fewer bits to fit the link. |
| <img src="images/led/stalled.svg" width="48" height="20" alt="blinking slowly"> | … **blinking slowly**, lit as long as dark | A stream was started but nothing is leaving the port. |
| <img src="images/led/warning.svg" width="48" height="20" alt="yellow, blinking"> | **Yellow, blinking** | Look: the radio is loaded, but the synthesizer of the band being captured is out of lock. |
| <img src="images/led/fault.svg" width="48" height="20" alt="red, blinking"> | **Red, blinking** | Stop: the stream ended by itself. The host's next request clears it. |
| <img src="images/led/heard.svg" width="48" height="20" alt="a short lift towards white"> | A short lift towards white | The host has just changed something: the unit heard it. One lift for one operation, however many steps it takes. |

The swatches move as the LED does: they breathe, blink and turn at its pace (the one for a stream's
brightness is drawn in cyan, and stands for any of the stream colours). Green, yellow and red mean go, look and stop wherever they stand still or blink on their own. The
fixed colours of a stream keep clear of them (a third of the circle from each other, and as far
from green and red); the rainbow only passes through them, always moving. A change from one
state to another fades over about half a second.

The white fills like a bar while the unit waits for its radio. Whatever comes next takes over at
once, without waiting for it to fill; if the unit comes back to white before it had filled, it
goes on from where it was, and once it has filled, the next time starts from low again.

## The reset button

The button behind the paperclip hole changes the unit's one slot for a login key
([platform-and-firmware.md](platform-and-firmware.md#the-paperclip-login-key-initkey)). While it is held, and for a moment after,
the LED is the button's: it shows what letting go would do, and then what was done. The receiver's
look returns when that is over.

| | What you see | What it means |
| --- | --- | --- |
| Held, first 5 s | **Green, rising** out of the dark | Letting go at 5 s will switch the slot's key **on** |
| | **Red, sinking** from full | Letting go at 5 s will switch the slot's key **off** |
| Held 5 s | A white flash, then the same colour **pulsing** | Let go now and it is switched |
| Held, first 10 s, empty slot | **White, rising** all the way, no flash at 5 s | Nothing to switch: nothing happens before 10 s |
| Held 10 s | A white flash, then **blue pulsing**, faster | Let go now and the slot opens for a new key |
| Held 15 s | A white flash, then **red blinking hard**, lit and dark | Let go now and the slot's key is erased |
| Let go early | What had filled runs out | Nothing happened |
| After letting go | **Green, twice up** and staying a moment | Switched on |
| | **Red, sinking** into the dark | Switched off |
| | **Blue, breathing** | Waiting for a key (`init/key`), up to three minutes; a press ends it |
| A key has come | **Magenta, two flashes and a rest** | The unit holds a key and has not kept it: hold the button 3 s to keep it, tap to discard it. A minute without a press discards it |
| Held for that key, first 3 s | **Green, rising** out of the dark | Letting go at 3 s will keep the key; letting go before discards it |
| Held 3 s | A white flash, then **green pulsing** | Let go now and the key is kept |
| Held 5 s, or let go after 3 s | A white flash, then **green, steady** for two seconds | The key is in. At 5 s it is kept without waiting for you to let go |
| A tap, or a minute | **Red, twice up and down**, then out | The key that came was discarded |
| | The blue goes out | The wait ended without a key |
| | The red pales to white as it sinks | Erased |
| | **Red, three times** | The key could not be kept |

Which way the key will be switched is said twice, by colour and by direction (rising or sinking),
because red against green is the colour blindness most people with one have. Green and red keep
their meaning here (go, stop); blue is the colour of waiting to be paired, and magenta, which
the button says nothing else in, of a key that is here and not yet taken. A key that waits is
told from the wait for one by its rhythm as well: two flashes, lit and dark, and a rest, not a
slow breath. A key discarded is two soft red pulses; three hard ones are a fault. `w1700k-led DEVICE --demo` walks
through these after the receiver's looks.

## How it decides

Every quarter of a second `w1700k-led` looks at what the unit knows of itself:

- the stream port's carrier, and whether bytes are leaving it (`/sys/class/net/eth1`);
- the controller's state record, which `w1700k` writes to the unit whenever it changes something
  (`/tmp/w1700k-state.json`): whether the radio is loaded, the band, its sample rate, the
  stream's packing, and the synthesizers' lock;
- the mark a stream's pump leaves when it ends (`/tmp/w1700k-stream.done`) while that record
  still says a stream is running.

- what the reset button is doing, which `w1700k-key` writes down the moment it changes
  (`/run/w1700k-key`): this one is looked at every frame, and read when it has changed.

`w1700k-led /dev/w1700k-sdr --status` prints the first three and the look that goes with it;
`--demo` walks through every look, and `--show H S B` sets one colour.

## How it shows it

Colours are hue, saturation and brightness (`kernel/w1700k_sdr/ledd.h`). Every look is a colour
in time (a brightness that is steady, breathing or blinking, and a hue that stays or goes round), and every fade and mix is done on
those three numbers: the hue goes the shorter way round, and white and dark, which have no hue of
their own, take the hue of what they fade to or from, so a fade never passes through a colour
neither end has. Only the last step turns a colour into the four emitters' levels: the hue's mix
of red, green and blue, what the three share handed to the white emitter (white is the white
emitter alone), and all of it scaled by the brightness, which is perceptual (the light is the
brightness to the power 2.2).

The levels go to the driver (`W1700K_SDR_LED`, four values 0 to 255), which has the SoC's own
waveform generators dim the four pins at 250 Hz (`kernel/w1700k_sdr/led.c`): nothing in software
toggles a pin, so the LED is steady however busy the unit is. Rendering fifty frames a second
costs under 1 % of one core.

| Stream | Hue |
| --- | --- |
| 40 Msps | 180° (cyan) |
| 80 Msps | 240° (blue) |
| 160 Msps | 300° (magenta) |
| 320 Msps (and 640/2) | all of them: once round the circle in 6 s |

The rainbow's turn was chosen on a unit from 4, 6 and 8 seconds. When it breathes (a reduced
320 Msps stream), a breath takes 2.5 s rather than the fixed colours' 3: half the turn would dim
the same two colours every time, and at 2.5 s each colour has its turn at full brightness.

## Tactical Mode (`LED_MODE=tactical`)

By default, `w1700k-led` runs in `LED_MODE=sdr` (`/etc/w1700k/led.conf`), strictly preserving the
receiver vocabulary above. For headless field deployments, switch live between `sdr` and `tactical`
via the Control Hub (`LED` selector / `POST /api/led`) or by writing `tactical` to
`/run/w1700k-led/mode` (zero restart, zero NAND writes).

In `tactical` mode, `w1700k-led` evaluates bounded atomic tmpfs hint files under
`/run/w1700k-led-hints/<source>` on its existing 0.25 s tick and displays the highest active
non-expired priority (TTL expiry guarantees a crashed daemon can never stick the LED):

| Priority | Hint State | Look | Meaning |
| :-: | --- | --- | --- |
| **5** | `fault` | **Rapid red strobe** (0.25 s) | Thermal failsafe (`w1700k-hubd`) or critical fault |
| **4** | `alert` | **Red strobe** (0.60 s) | SigWatch `ALERT`, GNSS jamming, or GNSS spoofing |
| **3** | `caution` | **Amber pulse** (1.20 s, hue 35°) | SigWatch `CAUTION` or active DroneID contact |
| **2** | `ok_gps` | **Breathing green** (3.00 s) | Valid GPS 3D fix with active sniffer/sensor feed |
| **1** | `searching` | **Slow cyan** (4.00 s) | Searching for GPS fix / idle tactical fallback |

The paperclip reset button still overlays both `sdr` and `tactical` modes whenever pressed.

## Device Identify (`POST /api/identify`)

From the Control Hub header, clicking **Identify** (next to **Diagnostics**) opens a device selector dropdown listing each known device with its runtime serial and IP address (one entry on standalone units, or every node when mesh discovery is present). Selecting a device sends `POST /api/identify` (`{"duration_s": 60}`, valid range `1..300`, or `{"stop": true}` to cancel early), which atomically writes a `CLOCK_MONOTONIC` millisecond expiry timestamp to `/run/w1700k-led/identify` (tmpfs, zero NAND writes; overridable via `W1700K_LED_IDENTIFY_FILE` / `--identify-file`).

On `w1700k-led`'s `0.25 s` tick, active identify requests overlay **both** `LED_MODE=sdr` and `LED_MODE=tactical`, alternating cleanly between bright **red** (`0.5 s`) and bright **blue** (`0.5 s`) for the full 60 seconds before automatically unlinking the expired file and resuming the normal LED state. Physical paperclip reset-button presses remain prioritized above identify at all times.
