/* ===========================================================================
 * F.A.N.G.S CONSOLE  ·  Cheap Yellow Display (ESP32-2432S028R)
 * ---------------------------------------------------------------------------
 * A desk base-station for the Ananzi / F.A.N.G.S platform. It polls the
 * `/api/console` summary over Wi-Fi and shows the live threat picture on the
 * CYD's 2.8" screen: a threat banner, the Spider Sense field sensor, and the
 * measured ATT&CK coverage. Tap the screen to cycle screens. The onboard RGB
 * LED glows with the threat level so it reads across the room.
 *
 * It is READ-ONLY: it never sends anything but an authenticated GET. No sensor
 * code here — your Flipper + ESP32-S2 is the sensor; this is the display.
 *
 * LIBRARIES (Arduino Library Manager):
 *   - TFT_eSPI        (Bodmer)      — configure User_Setup for the CYD (see README)
 *   - XPT2046_Touchscreen (Paul Stoffregen)
 *   - ArduinoJson     (v7, Benoit Blanchon)
 * Board: "ESP32 Dev Module" (esp32 by Espressif). See README.md for the exact
 * TFT_eSPI User_Setup and the board variant notes.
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

// Where F.A.N.G.S is served on your LAN (the Vite dev/preview server host:port).
const char* FANGS_HOST = "http://192.168.1.50:5173";
const char* CONSOLE_PATH = "/api/console";

// Must match CONSOLE_TOKEN on the server. Leave "" if the server has no token.
const char* CONSOLE_TOKEN = "";

const uint32_t POLL_MS = 15000;   // how often to refresh
// ---------------------------------------------------------------------------

// CYD onboard RGB LED (common-anode: drive LOW to light).
#define LED_R 4
#define LED_G 16
#define LED_B 17
// CYD TFT backlight.
#define TFT_BL 21

// CYD resistive touch (XPT2046) is on its own SPI bus.
#define TOUCH_CLK 25
#define TOUCH_MISO 39
#define TOUCH_MOSI 32
#define TOUCH_CS 33
#define TOUCH_IRQ 36

TFT_eSPI tft = TFT_eSPI();
SPIClass touchSPI(VSPI);
XPT2046_Touchscreen ts(TOUCH_CS, TOUCH_IRQ);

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
  char lastConf[2] = "";
  int lastRssi = 0;
  char lastName[24] = "";
  char recent[6][20];
  int recentN = 0;
} S;

int screen = 0;
const int SCREENS = 3;
uint32_t lastPoll = 0;
bool lastTouch = false;

// ------------------------------- helpers -----------------------------------
void setLed(uint8_t r, uint8_t g, uint8_t b) {
  // common-anode: 255 = off, 0 = full on → invert
  analogWrite(LED_R, 255 - r);
  analogWrite(LED_G, 255 - g);
  analogWrite(LED_B, 255 - b);
}

uint16_t threatColor() {
  if (!strcmp(S.threat, "CRITICAL")) return C_RED;
  if (!strcmp(S.threat, "ELEVATED")) return C_AMBER;
  if (!strcmp(S.threat, "NOMINAL")) return C_GREEN;
  return C_MUTE;
}

void header(const char* tab) {
  tft.fillRect(0, 0, 320, 22, C_PANEL);
  tft.setTextColor(C_GOLD, C_PANEL);
  tft.setTextDatum(ML_DATUM);
  tft.drawString("F.A.N.G.S", 8, 11, 2);
  tft.setTextColor(WiFi.status() == WL_CONNECTED ? C_GREEN : C_RED, C_PANEL);
  tft.fillCircle(150, 11, 3, WiFi.status() == WL_CONNECTED ? C_GREEN : C_RED);
  tft.setTextColor(C_MUTE, C_PANEL);
  tft.setTextDatum(MR_DATUM);
  tft.drawString(tab, 312, 11, 2);
  tft.setTextDatum(TL_DATUM);
}

// ------------------------------- screens -----------------------------------
void drawThreat() {
  header("THREAT 1/3");
  uint16_t c = threatColor();
  tft.fillRect(0, 22, 320, 96, C_BG);
  tft.setTextDatum(MC_DATUM);
  tft.setTextColor(c, C_BG);
  tft.drawString(S.ok ? S.threat : "OFFLINE", 160, 62, 4);
  tft.drawRect(40, 92, 240, 4, c);
  tft.fillRect(40, 92, 240, 4, c);
  tft.setTextColor(C_MUTE, C_BG);
  tft.drawString(S.why, 160, 108, 2);
  // coverage strip
  tft.setTextDatum(TL_DATUM);
  tft.setTextColor(C_INK, C_BG);
  char line[40];
  snprintf(line, sizeof(line), "ATT&CK coverage: %d%%  %s", S.covPct, S.covBand);
  tft.drawString(line, 10, 134, 2);
  // sensor one-liner
  snprintf(line, sizeof(line), "Spider Sense: %s", S.senConnected ? "online" : "idle");
  tft.setTextColor(S.senConnected ? C_GREEN : C_MUTE, C_BG);
  tft.drawString(line, 10, 158, 2);
  if (S.lastType[0]) {
    snprintf(line, sizeof(line), "last: %s %ddBm", S.lastType, S.lastRssi);
    tft.setTextColor(C_GOLD_D, C_BG);
    tft.drawString(line, 10, 182, 2);
  }
  tft.setTextColor(C_MUTE, C_BG);
  tft.drawString("tap to cycle >", 10, 214, 2);
}

void drawSensor() {
  header("SENSOR 2/3");
  tft.fillRect(0, 22, 320, 218, C_BG);
  tft.setTextColor(C_GOLD, C_BG);
  tft.drawString("SPIDER SENSE  (field RF)", 10, 30, 2);
  char line[40];
  tft.setTextColor(S.senConnected ? C_GREEN : C_RED, C_BG);
  snprintf(line, sizeof(line), "%s  ch%d  %d fr/s", S.senConnected ? "ONLINE" : "OFFLINE", S.senCh, S.senFps);
  tft.drawString(line, 10, 52, 2);
  tft.setTextColor(C_INK, C_BG);
  snprintf(line, sizeof(line), "detections: %d  (24h: %d)", S.senTotal, S.sen24h);
  tft.drawString(line, 10, 74, 2);
  tft.drawFastHLine(10, 96, 300, C_PANEL);
  tft.setTextColor(C_MUTE, C_BG);
  tft.drawString("recent:", 10, 100, 2);
  int y = 120;
  if (S.recentN == 0) {
    tft.setTextColor(C_MUTE, C_BG);
    tft.drawString("— nothing detected —", 10, y, 2);
  }
  for (int i = S.recentN - 1; i >= 0 && y < 232; i--) {
    tft.setTextColor(C_INK, C_BG);
    tft.drawString(S.recent[i], 10, y, 2);
    y += 20;
  }
}

void drawCoverage() {
  header("COVERAGE 3/3");
  tft.fillRect(0, 22, 320, 218, C_BG);
  uint16_t c = S.covPct >= 70 ? C_GREEN : S.covPct >= 40 ? C_AMBER : C_RED;
  tft.setTextDatum(MC_DATUM);
  char big[8];
  snprintf(big, sizeof(big), "%d%%", S.covPct);
  tft.setTextColor(c, C_BG);
  tft.drawString(big, 160, 90, 7);
  tft.drawString(S.covBand, 160, 150, 4);
  tft.setTextDatum(TL_DATUM);
  tft.setTextColor(C_MUTE, C_BG);
  tft.drawString("of real logged attacks, caught", 10, 196, 2);
  tft.drawString("measured on honeypot traces", 10, 216, 2);
}

void render() {
  if (screen == 0) drawThreat();
  else if (screen == 1) drawSensor();
  else drawCoverage();
}

// ------------------------------- network -----------------------------------
void fetchSummary() {
  if (WiFi.status() != WL_CONNECTED) { S.ok = false; return; }
  HTTPClient http;
  String url = String(FANGS_HOST) + CONSOLE_PATH;
  http.begin(url);
  http.setTimeout(4000);
  if (strlen(CONSOLE_TOKEN)) http.addHeader("Authorization", String("Bearer ") + CONSOLE_TOKEN);
  int code = http.GET();
  if (code != 200) { S.ok = false; http.end(); return; }

  JsonDocument doc;
  DeserializationError err = deserializeJson(doc, http.getStream());
  http.end();
  if (err) { S.ok = false; return; }

  S.ok = true;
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
    strlcpy(S.lastConf, sen["last"]["conf"] | "", sizeof(S.lastConf));
    S.lastRssi = sen["last"]["rssi"] | 0;
    strlcpy(S.lastName, sen["last"]["name"] | "", sizeof(S.lastName));
  } else { S.lastType[0] = 0; }

  S.recentN = 0;
  for (JsonObject d : sen["recent"].as<JsonArray>()) {
    if (S.recentN >= 6) break;
    const char* ty = d["type"] | "?";
    int rssi = d["rssi"] | 0;
    snprintf(S.recent[S.recentN], 20, "%-10s %ddBm", ty, rssi);
    S.recentN++;
  }

  setLed(S.r, S.g, S.b);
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

// ------------------------------- setup/loop --------------------------------
void setup() {
  Serial.begin(115200);
  pinMode(LED_R, OUTPUT); pinMode(LED_G, OUTPUT); pinMode(LED_B, OUTPUT);
  setLed(0, 0, 0);
  pinMode(TFT_BL, OUTPUT); digitalWrite(TFT_BL, HIGH);

  tft.init();
  tft.setRotation(1); // landscape, USB on the right
  tft.fillScreen(C_BG);

  touchSPI.begin(TOUCH_CLK, TOUCH_MISO, TOUCH_MOSI, TOUCH_CS);
  ts.begin(touchSPI);
  ts.setRotation(1);

  splash();

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) {
    setLed(60, 40, 0); delay(150); setLed(0, 0, 0); delay(150);
  }
  delay(400);
  fetchSummary();
  render();
  lastPoll = millis();
}

void loop() {
  // tap anywhere cycles the screen
  bool touched = ts.touched();
  if (touched && !lastTouch) {
    screen = (screen + 1) % SCREENS;
    render();
    delay(120); // debounce
  }
  lastTouch = touched;

  if (millis() - lastPoll >= POLL_MS) {
    fetchSummary();
    render();
    lastPoll = millis();
  }
  delay(20);
}
