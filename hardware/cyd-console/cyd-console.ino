/* ===========================================================================
 * F.A.N.G.S CONSOLE  ·  Cheap Yellow Display (ESP32-2432S028R)
 * ---------------------------------------------------------------------------
 * A desk base-station for the Ananzi / F.A.N.G.S platform. It shows the live
 * threat picture — threat level, the Spider Sense field sensor + board health,
 * and the measured ATT&CK coverage — and glows with the threat level so it
 * reads across the room.
 *
 * CONNECTION MODEL (chunk 1):
 *   - SSE stream (GET /api/console/stream) held open → a new hit pushes a fresh
 *     summary in <1s. Falls back to polling GET /api/console every 15s.
 *   - Honest degradation: on Wi-Fi/stream loss it keeps the last good picture,
 *     greys it, and shows a STALE badge with age — never old numbers as current.
 *   - Self-heal: Wi-Fi auto-reconnect + a 10-min no-data reboot.
 *
 * LIVABLE BASE STATION (chunk 2):
 *   - NTP clock (one clock drives everything below).
 *   - Night auto-dim + a minimal clock/threat night face, 22:00–07:00.
 *   - Quiet hours gate ATTENTION (screen wake + brightness), not data — a
 *     CRITICAL hit still lights the room; a tracker at 2am does not.
 *   - A FLIPPER board screen: uptime, last sync, frames/s, dropped, hits this
 *     outing — so you can confirm the sensor is alive before you head out.
 *
 * READ-ONLY: only authenticated GETs. Your Flipper + ESP32-S2 is the sensor.
 *
 * LIBRARIES: TFT_eSPI (Bodmer), XPT2046_Touchscreen (Paul Stoffregen),
 * ArduinoJson v7 (Benoit Blanchon). Board: ESP32 Dev Module. See README.md.
 * =========================================================================== */

#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>
#include <TFT_eSPI.h>
#include <XPT2046_Touchscreen.h>
#include <SPI.h>
#include <time.h>

// ----------------------------- CONFIG --------------------------------------
const char* WIFI_SSID = "YOUR_WIFI";
const char* WIFI_PASS = "YOUR_WIFI_PASSWORD";

const char* FANGS_HOST = "192.168.1.50"; // host/IP only, no scheme
const uint16_t FANGS_PORT = 5173;        // F.A.N.G.S server port
const char* CONSOLE_TOKEN = "";          // must match CONSOLE_TOKEN on the server; "" if none

const uint32_t POLL_MS = 15000;          // fallback poll cadence when streaming is down

// Clock + night behaviour. TZ_INFO is a POSIX TZ string — default US Eastern.
const char* TZ_INFO = "EST5EDT,M3.2.0,M11.1.0";
const int NIGHT_START = 22;               // 22:00 — begin dim/night face
const int NIGHT_END = 7;                  // 07:00 — end (wraps midnight)
const uint8_t BL_DAY = 255;               // daytime backlight
const uint8_t BL_NIGHT = 24;              // night backlight (CYD is bright)
const bool QUIET_ALLOW_CRITICAL = true;   // a CRITICAL hit still wakes at night
const uint32_t WAKE_MS = 20000;           // stay bright/awake this long after a wake

// Profile — "same sketch, one setting". WORK is the calm desk persona (brightness
// capped, stealth gesture armed, neutral night face); HOME is the full rig
// (full brightness, deep-red night face). Buzzer behaviour is scaffolded here
// for the alert-grammar tier.
#define PROFILE_WORK 0
#define PROFILE_HOME 1
const int PROFILE = PROFILE_WORK;
const uint8_t BL_WORK_CAP = 150;          // WORK caps daytime brightness (calm, less glare)
const bool BUZZER_ENABLED = (PROFILE == PROFILE_HOME); // used once the buzzer is wired
const uint32_t DOUBLE_MS = 350;           // double-tap window → stealth toggle
// ---------------------------------------------------------------------------

// Connection-state timing.
const uint32_t STREAM_RETRY_MS  = 4000;
const uint32_t STREAM_TIMEOUT_MS = 45000;
const uint32_t STALE_MS         = 50000;
const uint32_t HARD_REBOOT_MS   = 600000;
const uint32_t RENDER_MS        = 1000;

const char* STREAM_PATH = "/api/console/stream";
const char* POLL_PATH   = "/api/console";

#define LED_R 4
#define LED_G 16
#define LED_B 17
#define TFT_BL 21

#define TOUCH_CLK 25
#define TOUCH_MISO 39
#define TOUCH_MOSI 32
#define TOUCH_CS 33
#define TOUCH_IRQ 36

TFT_eSPI tft = TFT_eSPI();
SPIClass touchSPI(VSPI);
XPT2046_Touchscreen ts(TOUCH_CS, TOUCH_IRQ);
WiFiClient stream;

#define C_BG     0x0000
#define C_GOLD   0xFEA0
#define C_GOLD_D 0x9C60
#define C_RED    0xF800
#define C_GREEN  0x3DE8
#define C_AMBER  0xFE60
#define C_INK    0xCE59
#define C_MUTE   0x7BCF
#define C_PANEL  0x1082
#define C_RED_D  0x6000 // deep dim red (HOME night face)

// ------------------------------- state -------------------------------------
struct Summary {
  bool ok = false;
  char threat[12] = "—";
  char why[40] = "";
  uint8_t r = 0, g = 0, b = 0;
  int covPct = 0;
  char covBand[8] = "—";
  bool senConnected = false;
  int senFps = 0, senCh = 0, senTotal = 0, sen24h = 0;
  char lastType[16] = "";
  int lastRssi = 0;
  int recentN = 0;
  char recent[6][20];
  // board health (chunk 2) — only protocol-reported fields
  int uptimeSec = 0, dropped = 0;
  bool hopping = false;
  long lines = 0;
  long lastLineAgeMs = -1; // -1 = no link yet
} S;

int screen = 0;
const int SCREENS = 4; // THREAT · SENSOR · FLIPPER · COVERAGE
bool lastTouch = false;

bool streamConnected = false;
uint32_t lastGoodMs = 0, lastRxMs = 0, lastPollMs = 0, lastStreamTryMs = 0, lastRenderMs = 0;
int prevTotal = -1;        // detect a NEW detection
int sessionBaseTotal = -1; // "hits this outing" baseline (resets on reboot)
uint32_t wakeUntilMs = 0;
uint8_t blCurrent = 255;
char lastUpdatedHM[8] = ""; // wall-clock of the last good summary, when known

// gestures: single tap cycles, double tap toggles the stealth clock face
bool stealth = false;
bool tapPending = false;
uint32_t lastTapMs = 0;
uint32_t lastSig = 0; // last-painted display signature — repaint only when it changes

String sseLine, sseEvent, sseData;

// ------------------------------- helpers -----------------------------------
void setLed(uint8_t r, uint8_t g, uint8_t b) {
  analogWrite(LED_R, 255 - r);
  analogWrite(LED_G, 255 - g);
  analogWrite(LED_B, 255 - b);
}
void setBacklight(uint8_t level) {
  if (level == blCurrent) return;
  blCurrent = level;
  analogWrite(TFT_BL, level);
}
uint8_t blDay() { return PROFILE == PROFILE_WORK ? BL_WORK_CAP : BL_DAY; }
void wake() { wakeUntilMs = millis() + WAKE_MS; }
bool awake() { return millis() < wakeUntilMs; }

bool clockReady(struct tm& out) {
  if (!getLocalTime(&out, 5)) return false;     // ~non-blocking probe
  return (out.tm_year + 1900) >= 2021;
}
bool isNight() {
  struct tm t;
  if (!clockReady(t)) return false;             // unknown time → stay bright + normal
  int h = t.tm_hour;
  if (NIGHT_START == NIGHT_END) return false;
  if (NIGHT_START < NIGHT_END) return h >= NIGHT_START && h < NIGHT_END;
  return h >= NIGHT_START || h < NIGHT_END;      // wraps midnight
}
bool quietNow() { return isNight(); }           // chunk 3's buzzer mute will reuse this

bool isStale() { return (millis() - lastGoodMs) > STALE_MS || !S.ok; }
uint16_t threatColor() {
  if (!strcmp(S.threat, "CRITICAL")) return C_RED;
  if (!strcmp(S.threat, "ELEVATED")) return C_AMBER;
  if (!strcmp(S.threat, "NOMINAL")) return C_GREEN;
  return C_MUTE;
}
uint16_t ink(uint16_t normal) { return isStale() ? C_MUTE : normal; }

// Accent temperature — the chrome (wordmark, titles) warms with threat so you
// feel the room change before you read it. Calm gold is the baseline; it shifts
// to amber, then red. (The threat indicator itself stays green/amber/red, so
// NOMINAL still reads green there while the chrome stays a calm gold.)
uint16_t accent() {
  if (isStale()) return C_GOLD_D;
  if (!strcmp(S.threat, "CRITICAL")) return C_RED;
  if (!strcmp(S.threat, "ELEVATED")) return C_AMBER;
  return C_GOLD;
}

void fmtDur(long sec, char* out, size_t n) {
  if (sec < 0) { snprintf(out, n, "—"); return; }
  long h = sec / 3600, m = (sec % 3600) / 60, s = sec % 60;
  if (h) snprintf(out, n, "%ldh %02ldm", h, m);
  else if (m) snprintf(out, n, "%ldm %02lds", m, s);
  else snprintf(out, n, "%lds", s);
}
void fmtAge(long ms, char* out, size_t n) {
  if (ms < 0) { snprintf(out, n, "no link yet"); return; }
  fmtDur(ms / 1000, out, n);
}

// ------------------------------- parse -------------------------------------
void applyDoc(JsonDocument& doc) {
  strlcpy(S.threat, doc["threat"]["level"] | "—", sizeof(S.threat));
  strlcpy(S.why, doc["threat"]["why"] | "", sizeof(S.why));
  JsonArray rgb = doc["threat"]["rgb"];
  S.r = rgb[0] | 0; S.g = rgb[1] | 0; S.b = rgb[2] | 0;
  S.covPct = doc["coverage"]["pct"] | 0;
  strlcpy(S.covBand, doc["coverage"]["band"] | "—", sizeof(S.covBand));

  JsonObject sen = doc["sensor"];
  S.senConnected = sen["connected"] | false;
  S.senFps = sen["framesPerSec"] | 0;
  S.senCh = sen["channel"] | 0;
  S.senTotal = sen["total"] | 0;
  S.sen24h = sen["detections24h"] | 0;
  if (!sen["last"].isNull()) {
    strlcpy(S.lastType, sen["last"]["type"] | "", sizeof(S.lastType));
    S.lastRssi = sen["last"]["rssi"] | 0;
  } else { S.lastType[0] = 0; }

  JsonObject h = sen["health"];
  S.uptimeSec = h["uptimeSec"] | 0;
  S.hopping = h["hopping"] | false;
  S.dropped = h["dropped"] | 0;
  S.lines = h["lines"] | 0;
  S.lastLineAgeMs = h["lastLineAgeMs"].isNull() ? -1 : (long)(h["lastLineAgeMs"] | 0);

  S.recentN = 0;
  for (JsonObject d : sen["recent"].as<JsonArray>()) {
    if (S.recentN >= 6) break;
    const char* ty = d["type"] | "?";
    int rssi = d["rssi"] | 0;
    snprintf(S.recent[S.recentN], 20, "%-10s %ddBm", ty, rssi);
    S.recentN++;
  }

  S.ok = true;
  lastGoodMs = millis();
  setLed(S.r, S.g, S.b);
  if (sessionBaseTotal < 0) sessionBaseTotal = S.senTotal;

  struct tm t;
  if (clockReady(t)) strftime(lastUpdatedHM, sizeof(lastUpdatedHM), "%H:%M", &t);

  // A NEW detection → wake + jump to THREAT, unless quiet hours and it isn't CRITICAL.
  if (prevTotal >= 0 && S.senTotal > prevTotal) {
    bool critical = !strcmp(S.threat, "CRITICAL");
    if (!quietNow() || (critical && QUIET_ALLOW_CRITICAL)) { wake(); screen = 0; }
  }
  prevTotal = S.senTotal;
  render();
}

bool parseInto(const String& json) {
  JsonDocument doc;
  if (deserializeJson(doc, json)) return false;
  applyDoc(doc);
  return true;
}

// ------------------------------- SSE stream --------------------------------
bool openStream() {
  stream.stop();
  if (!stream.connect(FANGS_HOST, FANGS_PORT)) return false;
  stream.printf("GET %s HTTP/1.1\r\n", STREAM_PATH);
  stream.printf("Host: %s:%u\r\n", FANGS_HOST, FANGS_PORT);
  if (strlen(CONSOLE_TOKEN)) stream.printf("Authorization: Bearer %s\r\n", CONSOLE_TOKEN);
  stream.print("Accept: text/event-stream\r\nConnection: keep-alive\r\n\r\n");

  uint32_t t0 = millis();
  while (!stream.available() && millis() - t0 < 5000) delay(10);
  String statusLine = stream.readStringUntil('\n');
  if (statusLine.indexOf("200") < 0) { stream.stop(); return false; }
  while (stream.connected()) {
    String hdr = stream.readStringUntil('\n');
    if (hdr.length() == 0 || hdr == "\r") break;
    if (millis() - t0 > 6000) { stream.stop(); return false; }
  }
  lastRxMs = millis();
  sseLine = ""; sseEvent = ""; sseData = "";
  return true;
}

void dispatchSseLine(const String& line) {
  if (line.length() == 0) {
    if (sseEvent == "summary" && sseData.length()) parseInto(sseData);
    sseEvent = ""; sseData = "";
    return;
  }
  if (line.startsWith(":")) return;
  if (line.startsWith("event:")) { sseEvent = line.substring(6); sseEvent.trim(); }
  else if (line.startsWith("data:")) { String d = line.substring(5); d.trim(); sseData += d; }
}

void pumpStream() {
  while (stream.available()) {
    char c = stream.read();
    lastRxMs = millis();
    if (c == '\r') continue;
    if (c == '\n') { dispatchSseLine(sseLine); sseLine = ""; }
    else { sseLine += c; if (sseLine.length() > 600) sseLine = ""; }
  }
}

// ------------------------------- poll fallback -----------------------------
bool pollOnce() {
  if (WiFi.status() != WL_CONNECTED) return false;
  HTTPClient http;
  http.begin(String("http://") + FANGS_HOST + ":" + FANGS_PORT + POLL_PATH);
  http.setTimeout(4000);
  if (strlen(CONSOLE_TOKEN)) http.addHeader("Authorization", String("Bearer ") + CONSOLE_TOKEN);
  int code = http.GET();
  bool ok = false;
  if (code == 200) {
    JsonDocument doc;
    if (!deserializeJson(doc, http.getStream())) { applyDoc(doc); ok = true; }
  }
  http.end();
  return ok;
}

// ------------------------------- screens -----------------------------------
void header(const char* tab) {
  tft.fillRect(0, 0, 320, 22, C_PANEL);
  tft.setTextColor(accent(), C_PANEL);
  tft.setTextDatum(ML_DATUM);
  tft.drawString("F.A.N.G.S", 8, 11, 2);

  const char* badge; uint16_t bc; char buf[18];
  if (isStale()) {
    snprintf(buf, sizeof(buf), "STALE %lus", (unsigned long)((millis() - lastGoodMs) / 1000));
    badge = buf; bc = C_AMBER;
  } else if (streamConnected) { badge = "LIVE"; bc = C_GREEN; }
  else { badge = "POLL"; bc = C_AMBER; }
  tft.fillCircle(96, 11, 3, bc);
  tft.setTextColor(bc, C_PANEL);
  tft.drawString(badge, 104, 11, 2);

  tft.setTextColor(C_MUTE, C_PANEL);
  tft.setTextDatum(MR_DATUM);
  tft.drawString(tab, 312, 11, 2);
  tft.setTextDatum(TL_DATUM);
}

void staleFooter() {
  if (!isStale()) return;
  char line[40];
  unsigned long age = (millis() - lastGoodMs) / 1000;
  if (S.ok && lastUpdatedHM[0]) snprintf(line, sizeof(line), "last good %s  (%lus ago)", lastUpdatedHM, age);
  else if (S.ok) snprintf(line, sizeof(line), "last updated %lus ago", age);
  else snprintf(line, sizeof(line), "no data yet");
  tft.setTextColor(C_AMBER, C_BG);
  tft.setTextDatum(BL_DATUM);
  tft.drawString(line, 10, 238, 2);
  tft.setTextDatum(TL_DATUM);
}

void drawThreat() {
  header("THREAT 1/4");
  uint16_t c = isStale() ? C_MUTE : threatColor();
  tft.fillRect(0, 22, 320, 218, C_BG); // clear the FULL panel (was 96) so nothing bleeds through
  tft.setTextDatum(MC_DATUM);
  tft.setTextColor(c, C_BG);
  tft.drawString(S.ok ? S.threat : "CONNECTING", 160, 62, 4);
  tft.fillRect(40, 92, 240, 4, c);
  tft.setTextColor(ink(C_MUTE), C_BG);
  tft.drawString(S.why, 160, 108, 2);
  tft.setTextDatum(TL_DATUM);
  tft.setTextColor(ink(C_INK), C_BG);
  char line[40];
  snprintf(line, sizeof(line), "ATT&CK coverage: %d%%  %s", S.covPct, S.covBand);
  tft.drawString(line, 10, 134, 2);
  snprintf(line, sizeof(line), "Spider Sense: %s", S.senConnected ? "online" : "idle");
  tft.setTextColor(ink(S.senConnected ? C_GREEN : C_MUTE), C_BG);
  tft.drawString(line, 10, 158, 2);
  if (S.lastType[0]) {
    snprintf(line, sizeof(line), "last: %s %ddBm", S.lastType, S.lastRssi);
    tft.setTextColor(ink(C_GOLD_D), C_BG);
    tft.drawString(line, 10, 182, 2);
  }
  tft.setTextColor(C_MUTE, C_BG);
  tft.drawString("tap to cycle >", 10, 206, 2);
  staleFooter();
}

void drawSensor() {
  header("SENSOR 2/4");
  tft.fillRect(0, 22, 320, 218, C_BG);
  tft.setTextColor(accent(), C_BG);
  tft.drawString("SPIDER SENSE  (field RF)", 10, 30, 2);
  char line[40];
  tft.setTextColor(ink(S.senConnected ? C_GREEN : C_RED), C_BG);
  snprintf(line, sizeof(line), "%s  ch%d  %d fr/s", S.senConnected ? "ONLINE" : "OFFLINE", S.senCh, S.senFps);
  tft.drawString(line, 10, 52, 2);
  tft.setTextColor(ink(C_INK), C_BG);
  snprintf(line, sizeof(line), "detections: %d  (24h: %d)", S.senTotal, S.sen24h);
  tft.drawString(line, 10, 74, 2);
  tft.drawFastHLine(10, 96, 300, C_PANEL);
  tft.setTextColor(C_MUTE, C_BG);
  tft.drawString("recent:", 10, 100, 2);
  int y = 120;
  if (S.recentN == 0) { tft.setTextColor(C_MUTE, C_BG); tft.drawString("— nothing detected —", 10, y, 2); }
  for (int i = S.recentN - 1; i >= 0 && y < 214; i--) {
    tft.setTextColor(ink(C_INK), C_BG);
    tft.drawString(S.recent[i], 10, y, 2);
    y += 20;
  }
  staleFooter();
}

void drawFlipper() {
  header("FLIPPER 3/4");
  tft.fillRect(0, 22, 320, 218, C_BG);
  tft.setTextColor(accent(), C_BG);
  tft.drawString("SENSOR BOARD  (pre-flight)", 10, 30, 2);

  char line[44], a[16], b[16];
  tft.setTextColor(ink(S.senConnected ? C_GREEN : C_RED), C_BG);
  snprintf(line, sizeof(line), "link: %s%s", S.senConnected ? "UP" : "DOWN", S.hopping ? "  hopping" : "");
  tft.drawString(line, 10, 54, 2);

  fmtAge(S.lastLineAgeMs, a, sizeof(a));
  tft.setTextColor(ink(S.lastLineAgeMs >= 0 && S.lastLineAgeMs < 5000 ? C_GREEN : C_AMBER), C_BG);
  snprintf(line, sizeof(line), "last sync: %s", a);
  tft.drawString(line, 10, 78, 2);

  fmtDur(S.uptimeSec, b, sizeof(b));
  tft.setTextColor(ink(C_INK), C_BG);
  snprintf(line, sizeof(line), "uptime: %s   %d fr/s", b, S.senFps);
  tft.drawString(line, 10, 102, 2);

  snprintf(line, sizeof(line), "dropped: %d   lines: %ld", S.dropped, S.lines);
  tft.setTextColor(ink(S.dropped > 0 ? C_AMBER : C_INK), C_BG);
  tft.drawString(line, 10, 126, 2);

  int outing = (sessionBaseTotal >= 0) ? (S.senTotal - sessionBaseTotal) : 0;
  tft.setTextColor(ink(C_GOLD), C_BG);
  snprintf(line, sizeof(line), "hits this outing: %d", outing);
  tft.drawString(line, 10, 152, 2);

  tft.setTextColor(C_MUTE, C_BG);
  tft.drawString(S.senConnected ? "sensor is talking — good to go" : "no link — check the board", 10, 184, 2);
  staleFooter();
}

void drawCoverage() {
  header("COVERAGE 4/4");
  tft.fillRect(0, 22, 320, 218, C_BG);
  uint16_t c = isStale() ? C_MUTE : (S.covPct >= 70 ? C_GREEN : S.covPct >= 40 ? C_AMBER : C_RED);
  tft.setTextDatum(MC_DATUM);
  char big[8];
  snprintf(big, sizeof(big), "%d%%", S.covPct);
  tft.setTextColor(c, C_BG);
  tft.drawString(big, 160, 86, 7);
  tft.drawString(S.covBand, 160, 146, 4);
  tft.setTextDatum(TL_DATUM);
  tft.setTextColor(C_MUTE, C_BG);
  tft.drawString("of real logged attacks, caught", 10, 190, 2);
  staleFooter();
}

// Night face: minimal clock + threat gauge, dim. Shown only at night when idle.
void drawNightFace() {
  tft.fillScreen(C_BG);
  struct tm t; char hhmm[8] = "--:--";
  if (clockReady(t)) strftime(hhmm, sizeof(hhmm), "%H:%M", &t);
  tft.setTextDatum(MC_DATUM);
  tft.setTextColor(PROFILE == PROFILE_HOME ? C_RED_D : C_GOLD_D, C_BG); // HOME: deep-red night
  tft.drawString(hhmm, 160, 96, 7);
  uint16_t c = isStale() ? C_MUTE : threatColor();
  tft.fillCircle(132, 168, 6, c);
  tft.setTextColor(c, C_BG);
  tft.drawString(S.ok ? S.threat : "—", 176, 168, 4);
  tft.setTextDatum(TL_DATUM);
}

// Stealth: a desk clock, nothing more. No wordmark, no labels, no detection
// detail — a passerby sees a clock; a double-tap brings the console back. The
// one small accent dot stands in for the gauge arc until the visual tier.
void drawStealthFace() {
  tft.fillScreen(C_BG);
  struct tm t; char hhmm[8] = "--:--";
  if (clockReady(t)) strftime(hhmm, sizeof(hhmm), "%H:%M", &t);
  tft.setTextDatum(MC_DATUM);
  tft.setTextColor(C_GOLD_D, C_BG);
  tft.drawString(hhmm, 160, 110, 7);
  tft.fillCircle(160, 172, 4, accent());
  tft.setTextDatum(TL_DATUM);
}

// single tap cycles (except in stealth); double tap toggles stealth
void onSingleTap() { wake(); if (!stealth) screen = (screen + 1) % SCREENS; render(); }
void onDoubleTap() { stealth = !stealth; wake(); render(); }

// A compact signature of everything on screen. The loop repaints only when this
// changes, so an idle console never flickers but a real change (data, view,
// ticking stale age, the clock minute on a clock face) repaints at once.
static inline uint32_t sigMix(uint32_t h, uint32_t v) { h ^= v; return h * 16777619u; }
uint32_t renderSig() {
  uint32_t h = 2166136261u;
  bool dim = isNight() && !awake();
  h = sigMix(h, (uint32_t)screen);
  h = sigMix(h, stealth ? 1u : 0u);
  h = sigMix(h, dim ? 2u : 0u);
  h = sigMix(h, awake() ? 4u : 0u);
  h = sigMix(h, isStale() ? 8u : 0u);
  h = sigMix(h, (uint8_t)S.threat[0]);
  h = sigMix(h, (uint32_t)S.covPct);
  h = sigMix(h, (uint32_t)S.senTotal);
  h = sigMix(h, S.senConnected ? 1u : 0u);
  if (isStale()) h = sigMix(h, (uint32_t)((millis() - lastGoodMs) / 1000)); // age ticks per second
  if (stealth || dim) { struct tm t; if (clockReady(t)) h = sigMix(h, (uint32_t)(t.tm_hour * 60 + t.tm_min)); }
  return h;
}

void render() {
  lastSig = renderSig();
  lastRenderMs = millis();
  bool dim = isNight() && !awake();
  setBacklight(dim ? BL_NIGHT : blDay());        // WORK caps daytime brightness
  if (stealth) { drawStealthFace(); return; }     // privacy face overrides everything
  if (dim) { drawNightFace(); return; }
  if (screen == 0) drawThreat();
  else if (screen == 1) drawSensor();
  else if (screen == 2) drawFlipper();
  else drawCoverage();
}

// ------------------------------- splash ------------------------------------
void splash() {
  tft.fillScreen(C_BG);
  tft.setTextDatum(MC_DATUM);
  tft.setTextColor(C_GOLD, C_BG);
  tft.drawString("F.A.N.G.S", 160, 86, 4);
  tft.setTextColor(C_GOLD_D, C_BG);
  tft.drawString("Fast Adversary Network Graphing Suite", 160, 118, 2);
  tft.setTextColor(C_RED, C_BG);
  tft.drawString("ACCESS GRANTED", 160, 150, 4);
  tft.setTextDatum(TL_DATUM);
}

// ------------------------------- wifi / watchdog ---------------------------
void ensureWifi() {
  if (WiFi.status() == WL_CONNECTED) return;
  WiFi.disconnect();
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 12000) {
    setLed(60, 40, 0); delay(150); setLed(0, 0, 0); delay(150);
  }
  if (WiFi.status() == WL_CONNECTED) setLed(S.r, S.g, S.b);
}

void softWatchdog() {
  if (millis() - lastGoodMs > HARD_REBOOT_MS) ESP.restart();
}

// ------------------------------- setup/loop --------------------------------
void setup() {
  Serial.begin(115200);
  pinMode(LED_R, OUTPUT); pinMode(LED_G, OUTPUT); pinMode(LED_B, OUTPUT);
  setLed(0, 0, 0);
  pinMode(TFT_BL, OUTPUT); blCurrent = 0; setBacklight(blDay());

  tft.init();
  tft.setRotation(1);
  tft.fillScreen(C_BG);

  touchSPI.begin(TOUCH_CLK, TOUCH_MISO, TOUCH_MOSI, TOUCH_CS);
  ts.begin(touchSPI);
  ts.setRotation(1);

  splash();

  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.persistent(false);
  lastGoodMs = millis();
  ensureWifi();

  if (WiFi.status() == WL_CONNECTED) {
    configTzTime(TZ_INFO, "pool.ntp.org", "time.nist.gov");
    streamConnected = openStream();
    if (!streamConnected) pollOnce();
  }
  render();
}

void loop() {
  softWatchdog();

  // gesture machine: a rising edge is a tap; a second tap inside DOUBLE_MS is a
  // double-tap (stealth), otherwise the pending single tap resolves (cycle).
  bool touched = ts.touched();
  if (touched && !lastTouch) {
    uint32_t t = millis();
    if (tapPending && t - lastTapMs <= DOUBLE_MS) { tapPending = false; onDoubleTap(); }
    else { tapPending = true; lastTapMs = t; }
  }
  lastTouch = touched;
  if (tapPending && millis() - lastTapMs > DOUBLE_MS) { tapPending = false; onSingleTap(); }

  uint32_t now = millis();

  if (WiFi.status() != WL_CONNECTED) {
    streamConnected = false;
    stream.stop();
    ensureWifi();
  } else if (streamConnected) {
    pumpStream();
    if (!stream.connected() || now - lastRxMs > STREAM_TIMEOUT_MS) {
      stream.stop();
      streamConnected = false;
    }
  } else {
    if (now - lastStreamTryMs > STREAM_RETRY_MS) {
      lastStreamTryMs = now;
      streamConnected = openStream();
    }
    if (!streamConnected && now - lastPollMs > POLL_MS) {
      lastPollMs = now;
      pollOnce();
    }
  }

  // repaint only when something visibly changed — calm, and no 1Hz flicker
  if (renderSig() != lastSig) render();
  delay(10);
}
