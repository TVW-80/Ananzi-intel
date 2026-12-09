# F.A.N.G.S Console — Cheap Yellow Display (CYD)

A desk base-station for the Ananzi / **F.A.N.G.S** platform. The CYD
(ESP32-2432S028R, 2.8" 320×240 touch TFT) polls the F.A.N.G.S server over
Wi-Fi and shows the live threat picture across the room:

- **THREAT** — composite level (CRITICAL / ELEVATED / NOMINAL) with the reason,
  plus coverage and the latest Spider Sense hit at a glance.
- **SENSOR** — the Spider Sense field sensor (your Flipper Zero + ESP32-S2):
  online/offline, channel, frames/s, total and 24-hour detection counts, and a
  rolling list of recent detections.
- **FLIPPER** — a pre-flight board check: link up/down, last sync, uptime,
  frames/s, dropped frames, and hits this outing — so you can confirm the sensor
  is alive and talking before you walk out the door. (There is no battery
  readout: the `SQW` protocol doesn't report one, so the console doesn't invent
  one.)
- **COVERAGE** — the measured ATT&CK capture rate from the honeypot traces.

Tap the screen to cycle screens. The onboard RGB LED glows with the threat
level (red / amber / green) so the status reads without looking closely.

### Night mode & quiet hours

The console keeps an NTP clock. Between `NIGHT_START` and `NIGHT_END`
(default 22:00–07:00) it dims the backlight and shows a minimal **night face** —
just the clock and a threat dot. Quiet hours gate *attention*, not data: a new
surveillance or tracker hit updates silently in the background, but a
**CRITICAL** field attack still wakes the screen and brightens it (set
`QUIET_ALLOW_CRITICAL = false` to suppress even that). Tapping always wakes it to
full brightness for 20s.

### Profiles, stealth & accent temperature

- **Profiles** (`PROFILE` — `PROFILE_WORK` or `PROFILE_HOME`, one compile-time
  setting): **Work** is the calm desk persona — daytime brightness capped
  (`BL_WORK_CAP`), stealth armed, neutral night face. **Home** is the full rig —
  full brightness, deep-red night face. (A `BUZZER_ENABLED` flag is scaffolded
  for the alert-grammar tier.)
- **Stealth (double-tap):** a double-tap drops the console to a bare desk-clock
  face — just the time and one small accent dot, no wordmark, no labels, no
  detection detail. A passerby sees a clock; double-tap again to bring the
  console back. Single-tap still cycles screens (except while in stealth).
- **Accent temperature:** the chrome (wordmark, titles) warms with threat —
  calm **gold** at baseline, shifting to **amber**, then **red** — so you feel
  the room change before you read it. The threat indicator itself keeps its own
  green / amber / red, so "all good" still reads green while the chrome stays a
  calm gold.

**It is read-only.** The console only issues authenticated GETs. There is no
sensor or attack code on this device — your Flipper + ESP32-S2 is the sensor;
the CYD is the display.

## Connection model (how it stays trustworthy)

- **Live push (primary):** it holds open a Server-Sent Events stream,
  `GET /api/console/stream`. When a new Spider Sense hit lands on the server, a
  fresh summary is pushed in well under a second — the LED turns red the moment
  something happens, not up to 15s later, and the screen wakes to THREAT.
- **Poll (fallback):** if the stream can't open, it falls back to
  `GET /api/console` every 15s.
- **Last-known / STALE:** on Wi-Fi or stream loss it keeps the last good picture
  on screen, **greys it**, and shows a `STALE` badge with the age
  ("last updated 42s ago"). It never paints old numbers as if they were current.
- **Self-heal:** Wi-Fi auto-reconnects; if nothing good arrives for 10 minutes
  the device reboots itself, so it recovers overnight without you touching it.

---

## What it talks to

Two endpoints added to the F.A.N.G.S app (branch `anansi-0.3.0`):

```
GET /api/console          one-shot compact summary (poll fallback)
GET /api/console/stream   Server-Sent Events: the same summary, pushed on every
                          Spider Sense change, plus a ~20s heartbeat
```

Both return the same compact summary, fused from the generated ATT&CK coverage
snapshot and the in-memory Spider Sense feed. Example:

```json
{
  "v": 1,
  "generatedAt": 1796767736052,
  "threat": { "level": "NOMINAL", "color": "#3fd07a", "rgb": [63,208,122], "why": "quiet" },
  "coverage": { "pct": 76, "band": "STRONG" },
  "sensor": {
    "name": "Spider Sense", "connected": false, "running": false,
    "framesPerSec": 0, "channel": 0, "total": 0, "detections24h": 0,
    "last": null, "recent": [],
    "health": {
      "uptimeSec": 0, "hopping": false, "dropped": 0,
      "lines": 0, "lastLineAgeMs": null
    }
  }
}
```

Threat composite (documented, honest by construction):
- **CRITICAL** — attack-capable gear seen in the last 10 min (deauth / evil-twin).
- **ELEVATED** — any surveillance detection in the last 30 min, **or** coverage is weak.
- **NOMINAL** — otherwise.

The endpoint is cheap: it reads a static snapshot and in-memory state, never an
upstream fetch, so the CYD's ~15 s poll is safe.

---

## Hardware

- **Board:** ESP32-2432S028R ("Cheap Yellow Display"), 2.8" ILI9341 TFT,
  XPT2046 resistive touch, onboard RGB LED.
- Variants exist (micro-USB vs USB-C, resistive vs capacitive touch). This
  sketch targets the common **resistive** micro-USB/USB-C ILI9341 board. If your
  panel is a different controller, adjust the TFT_eSPI setup below.

---

## Libraries (Arduino Library Manager)

- **TFT_eSPI** (Bodmer)
- **XPT2046_Touchscreen** (Paul Stoffregen)
- **ArduinoJson** v7 (Benoit Blanchon)

Board support: **esp32 by Espressif** (Boards Manager). Select **ESP32 Dev Module**.

### TFT_eSPI User_Setup for the CYD

TFT_eSPI is configured at compile time. The simplest path is to edit
`User_Setup.h` in the installed TFT_eSPI library and replace its body with:

```cpp
#define ILI9341_2_DRIVER            // CYD panel (try ILI9341_DRIVER if colours look wrong)

#define TFT_WIDTH  240
#define TFT_HEIGHT 320

// ESP32-2432S028R display bus (VSPI)
#define TFT_MISO 12
#define TFT_MOSI 13
#define TFT_SCLK 14
#define TFT_CS   15
#define TFT_DC    2
#define TFT_RST  -1
#define TFT_BL   21                 // backlight
#define TFT_BACKLIGHT_ON HIGH

#define LOAD_GLCD
#define LOAD_FONT2
#define LOAD_FONT4
#define LOAD_FONT6
#define LOAD_FONT7
#define LOAD_GFXFF
#define SMOOTH_FONT

#define SPI_FREQUENCY       55000000
#define SPI_READ_FREQUENCY  20000000
#define SPI_TOUCH_FREQUENCY  2500000
```

> The touch controller runs on a **separate** SPI bus and is driven by the
> `XPT2046_Touchscreen` library inside the sketch (pins 25/39/32/33/36), so you
> do **not** enable `TOUCH_CS` in the TFT_eSPI setup.

If your colours are inverted or the red/blue channels are swapped, switch
between `ILI9341_DRIVER` and `ILI9341_2_DRIVER`, or add `#define TFT_INVERSION_ON`.

---

## Configure the sketch

Edit the CONFIG block at the top of `cyd-console.ino`:

```cpp
const char* WIFI_SSID   = "YOUR_WIFI";
const char* WIFI_PASS   = "YOUR_WIFI_PASSWORD";
const char* FANGS_HOST  = "192.168.1.50";  // host/IP only, no scheme
const uint16_t FANGS_PORT = 5173;          // the F.A.N.G.S server port
const char* CONSOLE_TOKEN = "";            // must match CONSOLE_TOKEN on the server; "" if none
const uint32_t POLL_MS = 15000;            // fallback poll cadence when streaming is down

const char* TZ_INFO = "EST5EDT,M3.2.0,M11.1.0"; // POSIX TZ string (default US Eastern)
const int NIGHT_START = 22;                // dim/night face from 22:00
const int NIGHT_END = 7;                   // …until 07:00 (wraps midnight)
const uint8_t BL_DAY = 255;                // daytime backlight
const uint8_t BL_NIGHT = 24;               // night backlight
const bool QUIET_ALLOW_CRITICAL = true;    // a CRITICAL hit still wakes at night
```

`TZ_INFO` is a POSIX TZ string — e.g. `PST8PDT,M3.2.0,M11.1.0` (US Pacific),
`CST6CDT,M3.2.0,M11.1.0` (US Central), `GMT0BST,M3.5.0/1,M10.5.0` (UK). The clock
is used for the "last good HH:MM" stamp, night dimming, and quiet hours.

`FANGS_HOST` / `FANGS_PORT` point at wherever the Vite server is reachable on
your network — the dev server (`npm run dev -- --host`) or the preview server
(`npm run build && npm run preview -- --host`), bound so the CYD can reach it.

---

## Optional: lock the endpoint

The console endpoint is open by default (handy on a trusted LAN). To require a
token, set an environment variable on the server before starting it:

```bash
CONSOLE_TOKEN="pick-a-long-random-string" npm run dev
```

Then put the same value in `CONSOLE_TOKEN` in the sketch. The CYD sends it as
`Authorization: Bearer <token>`; without it the server returns `401`.

Keep the token out of version control — it is a device config value, not a
committed secret.

---

## Flash

1. Install the libraries and the TFT_eSPI User_Setup above.
2. Open `cyd-console.ino`, fill in the CONFIG block.
3. Board: **ESP32 Dev Module**. Select the CYD's serial port.
4. Upload. On boot you'll see the **F.A.N.G.S / ACCESS GRANTED** splash while it
   joins Wi-Fi (LED blinks amber), then the THREAT screen.

---

## Roadmap

This is the display half. Next steps already planned for F.A.N.G.S:
- deeper Spider Sense analytics (map detections to ATT&CK / Diamond, register
  Spider Sense as a knowledge-graph sensor);
- an optional field-sensor board that posts detections over HTTP (`/api/sensor`)
  so a second CYD could act as a fixed 24/7 home sensor as well as a console.
