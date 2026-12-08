/* ===========================================================================
 * F.A.N.G.S CONSOLE  ·  Cheap Yellow Display (ESP32-2432S028R)
 * ---------------------------------------------------------------------------
 * A desk base-station for the Ananzi / F.A.N.G.S platform. It shows the live
 * threat picture — threat level, the Spider Sense field sensor, and the measured
 * ATT&CK coverage — and glows with the threat level so it reads across the room.
 *
 * CONNECTION MODEL (chunk 1 — "make it trustworthy and instant"):
 *   - Primary: an SSE stream (GET /api/console/stream) held open. A new Spider
 *     Sense hit on the server pushes a fresh summary in well under a second, so
 *     the LED turns red the moment something lands, not up to 15s later.
 *   - Fallback: if the stream can't open, it polls GET /api/console every 15s.
 *   - Honest degradation: on Wi-Fi/stream loss it KEEPS the last good picture,
 *     greys it, and shows how old it is ("updated 42s ago") with a STALE badge —
 *     it never shows stale numbers as if they were current.
 *   - Self-heal: Wi-Fi auto-reconnects; if nothing good arrives for a long
 *     stretch the device reboots itself so it recovers overnight untouched.
 *
 * It is READ-ONLY: only an authenticated GET. No sensor code here — your Flipper
 * + ESP32-S2 is the sensor; this is the display.
 *
 * LIBRARIES (Arduino Library Manager): TFT_eSPI (Bodmer), XPT2046_Touchscreen
 * (Paul Stoffregen), ArduinoJson v7 (Benoit Blanchon). Board: ESP32 Dev Module.
 * See README.md for the TFT_eSPI User_Setup and wiring.
 * =========================================================================== */

#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>
#include <TFT_eSPI.h>
#include <XPT2046_Touchscreen.h>
#include <SPI.h>

// ----------------------------- CONFIG --------------------------------------
const char* WIFI_SSID = "YOUR_WIFI";
const char* WIFI_PASS = "YOUR_WIFI_PASSWORD";

// Your F.A.N.G.S server on the LAN — host/IP and port, no scheme (keeps the
// on-device code simple and avoids URL parsing).
const char* FANGS_HOST = "192.168.1.50";
const uint16_t FANGS_PORT = 5173;

// Must match CONSOLE_TOKEN on the server. Leave "" if the server has no token.
const char* CONSOLE_TOKEN = "";

const uint32_t POLL_MS = 15000;          // fallback poll cadence when streaming is down
// ---------------------------------------------------------------------------

// Timing for the connection-state machine.
const uint32_t STREAM_RETRY_MS  = 4000;   // how often to retry opening the stream
const uint32_t STREAM_TIMEOUT_MS = 45000; // no bytes (incl 20s heartbeat) → stream dead
const uint32_t STALE_MS         = 50000;  // no good summary this long → badge STALE
const uint32_t HARD_REBOOT_MS   = 600000; // no good summary for 10 min → self-heal reboot
const uint32_t RENDER_MS        = 1000;   // re-render at least this often (ticks the age)

const char* STREAM_PATH = "/api/console/stream";
const char* POLL_PATH   = "/api/console";

// CYD onboard RGB LED (common-anode: drive LOW to light).
#define LED_R 4
#define LED_G 16
#define LED_B 17
#define TFT_BL 21 // backlight

// CYD resistive touch (XPT2046) on its own SPI bus.
#define TOUCH_CLK 25
#define TOUCH_MISO 39
#define TOUCH_MOSI 32
#define TOUCH_CS 33
#define TOUCH_IRQ 36

TFT_eSPI tft = TFT_eSPI();
SPIClass touchSPI(VSPI);
XPT2046_Touchscreen ts(TOUCH_CS, TOUCH_IRQ);
WiFiClient stream; // the held-open SSE connection

// F.A.N.G.S theme (RGB565).
#define C_BG     0x0000
#define C_GOLD   0xFEA0
#define C_GOLD_D 0x9C60
#define C_RED    0xF800
#define C_GREEN  0x3DE8
#define C_AMBER  0xFE60
#define C_INK    0xCE59
#define C_MUTE   0x7BCF
#define C_PANEL  0x1082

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
} S;

int screen = 0;
const int SCREENS = 3;
bool lastTouch = false;

bool streamConnected = false;
uint32_t lastGoodMs = 0;    // millis of last successful summary (stream or poll)
uint32_t lastRxMs = 0;      // millis of last byte on the stream (incl heartbeat)
uint32_t lastPollMs = 0;
uint32_t lastStreamTryMs = 0;
uint32_t lastRenderMs = 0;
int prevTotal = -1;         // to detect a NEW detection → wake + jump to THREAT

// SSE line assembly.
String sseLine, sseEvent, sseData;

// ------------------------------- helpers -----------------------------------
void setLed(uint8_t r, uint8_t g, uint8_t b) {
  analogWrite(LED_R, 255 - r);
  analogWrite(LED_G, 255 - g);
  analogWrite(LED_B, 255 - b);
}
void backlight(bool on) { digitalWrite(TFT_BL, on ? HIGH : LOW); } // PWM dimming arrives in chunk 2

bool isStale() { return (millis() - lastGoodMs) > STALE_MS || !S.ok; }

uint16_t threatColor() {
  if (!strcmp(S.threat, "CRITICAL")) return C_RED;
  if (!strcmp(S.threat, "ELEVATED")) return C_AMBER;
  if (!strcmp(S.threat, "NOMINAL")) return C_GREEN;
  return C_MUTE;
}
// Content ink: greyed when the picture is stale, so old numbers never look live.
uint16_t ink(uint16_t normal) { return isStale() ? C_MUTE : normal; }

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

  // A NEW detection arrived → wake the screen and jump to THREAT.
  if (prevTotal >= 0 && S.senTotal > prevTotal) {
    backlight(true);
    screen = 0;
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
  // skip headers up to the blank line
  while (stream.connected()) {
    String h = stream.readStringUntil('\n');
    if (h.length() == 0 || h == "\r") break;
    if (millis() - t0 > 6000) { stream.stop(); return false; }
  }
  lastRxMs = millis();
  sseLine = ""; sseEvent = ""; sseData = "";
  return true;
}

void dispatchSseLine(const String& line) {
  if (line.length() == 0) { // event boundary
    if (sseEvent == "summary" && sseData.length()) parseInto(sseData);
    sseEvent = ""; sseData = "";
    return;
  }
  if (line.startsWith(":")) return; // heartbeat / comment
  if (line.startsWith("event:")) { sseEvent = line.substring(6); sseEvent.trim(); }
  else if (line.startsWith("data:")) { String d = line.substring(5); d.trim(); sseData += d; }
}

// Read whatever bytes are waiting, assembling lines by '\n' (robust: never
// blocks on a partial line the way readStringUntil would).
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
  tft.setTextColor(C_GOLD, C_PANEL);
  tft.setTextDatum(ML_DATUM);
  tft.drawString("F.A.N.G.S", 8, 11, 2);

  // connection badge — the honest status of what you're looking at
  const char* badge; uint16_t bc;
  char buf[18];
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
  char line[36];
  unsigned long age = (millis() - lastGoodMs) / 1000;
  snprintf(line, sizeof(line), S.ok ? "last updated %lus ago" : "no data yet", age);
  tft.setTextColor(C_AMBER, C_BG);
  tft.setTextDatum(BL_DATUM);
  tft.drawString(line, 10, 238, 2);
  tft.setTextDatum(TL_DATUM);
}

void drawThreat() {
  header("THREAT 1/3");
  uint16_t c = isStale() ? C_MUTE : threatColor();
  tft.fillRect(0, 22, 320, 96, C_BG);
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
  header("SENSOR 2/3");
  tft.fillRect(0, 22, 320, 218, C_BG);
  tft.setTextColor(ink(C_GOLD), C_BG);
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

void drawCoverage() {
  header("COVERAGE 3/3");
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

void render() {
  lastRenderMs = millis();
  if (screen == 0) drawThreat();
  else if (screen == 1) drawSensor();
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
  // Self-heal: if nothing good has arrived for a long stretch, reboot. The
  // clock starts at boot, so a never-connecting device also recovers.
  if (millis() - lastGoodMs > HARD_REBOOT_MS) ESP.restart();
}

// ------------------------------- setup/loop --------------------------------
void setup() {
  Serial.begin(115200);
  pinMode(LED_R, OUTPUT); pinMode(LED_G, OUTPUT); pinMode(LED_B, OUTPUT);
  setLed(0, 0, 0);
  pinMode(TFT_BL, OUTPUT); backlight(true);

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
  lastGoodMs = millis(); // start the self-heal clock at boot
  ensureWifi();

  if (WiFi.status() == WL_CONNECTED) {
    streamConnected = openStream();
    if (!streamConnected) pollOnce();
  }
  render();
}

void loop() {
  softWatchdog();

  // tap anywhere cycles the screen
  bool touched = ts.touched();
  if (touched && !lastTouch) { screen = (screen + 1) % SCREENS; render(); delay(120); }
  lastTouch = touched;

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

  // keep the badge/age ticking even when no data changes
  if (now - lastRenderMs > RENDER_MS) render();
  delay(10);
}
