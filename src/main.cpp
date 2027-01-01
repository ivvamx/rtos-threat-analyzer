#include <Arduino.h>
#include <Wire.h>
#include <ESP8266WiFi.h>
#include <LittleFS.h>
#include <U8g2lib.h>
#include "config.h"
#include "baseline.h"
#include "sniffer_types.h"

extern "C" {
#include "user_interface.h"
}

// OLED #1: Hardware I2C (D1/D2, 0x3C)
#if OLED_USE_SH1106
U8G2_SH1106_128X64_NONAME_F_HW_I2C u8g2_oled1(U8G2_R0, U8X8_PIN_NONE, PIN_OLED_SCL, PIN_OLED_SDA);
U8G2_SH1106_128X64_NONAME_F_SW_I2C u8g2_oled2(U8G2_R0, PIN_OLED2_SCL, PIN_OLED2_SDA, U8X8_PIN_NONE);
#else
U8G2_SSD1306_128X64_NONAME_F_HW_I2C u8g2_oled1(U8G2_R0, U8X8_PIN_NONE, PIN_OLED_SCL, PIN_OLED_SDA);
U8G2_SSD1306_128X64_NONAME_F_SW_I2C u8g2_oled2(U8G2_R0, PIN_OLED2_SCL, PIN_OLED2_SDA, U8X8_PIN_NONE);
#endif

enum class AppState : uint8_t {
  SCANNING,
  SELECT_HOME,
  MONITORING
};

enum class MonitorPage : uint8_t {
  RADAR,
  THREAT,
  BASELINE
};

struct ButtonState {
  bool     stableLow      = false;
  bool     lastRawLow     = false;
  bool     longPressFired = false;
  uint32_t lastEdgeMs     = 0;
  uint32_t pressedAtMs    = 0;
};

constexpr uint8_t EVENT_QUEUE_SIZE = 32;
static volatile SniffEvent eventQueue[EVENT_QUEUE_SIZE];
static volatile uint8_t qHead = 0;
static volatile uint8_t qTail = 0;

static uint32_t winDeauth = 0, winDisassoc = 0, winBeacon = 0, winProbe = 0, winData = 0;
static uint8_t  radarHistory[32] = {0};
static uint8_t  radarIdx = 0;

static TrafficStats stats;
static GuardMode guardMode = GuardMode::HOME_GUARD;
static MonitorPage monitorPage = MonitorPage::RADAR;

static ButtonState flashBtn;
static AppState appState = AppState::SCANNING;
static uint8_t detectedI2cAddr = 0x3C;
static bool fsMounted = false;

static ScanCandidate candidates[SCAN_MAX_CANDIDATES];
static uint8_t candidateCount = 0;
static int8_t  selectedIdx    = 0;

static HomeBaseline homeBaseline;
static bool hasSavedBaseline = false;

static uint32_t lastSecMs       = 0;
static uint32_t lastHopMs       = 0;
static uint32_t lastUi1RenderMs  = 0;
static uint32_t lastUi2RenderMs  = 0;
static uint32_t ledOffAtMs      = 0;

void IRAM_ATTR promiscuousCb(uint8_t* buf, uint16_t len) {
  constexpr uint16_t RX_CTRL_LEN = sizeof(SdkRxCtrl);
  if (buf == nullptr || len < RX_CTRL_LEN + 24) return;

  const auto* pkt = reinterpret_cast<const SdkSnifferPkt*>(buf);
  const uint8_t* frame = pkt->payload;
  const uint16_t frameLen = len - RX_CTRL_LEN;

  const uint8_t fc0 = frame[0];
  const uint8_t type = (fc0 >> 2) & 0x03;
  const uint8_t subtype = (fc0 >> 4) & 0x0F;

  const uint8_t nextHead = static_cast<uint8_t>((qHead + 1) % EVENT_QUEUE_SIZE);
  if (nextHead == qTail) return;

  volatile SniffEvent& dst = eventQueue[qHead];
  dst.subtype = static_cast<uint8_t>(subtype | (type << 4));
  dst.channel = wifi_get_channel();
  dst.rssi = static_cast<int8_t>(pkt->rx_ctrl.rssi);
  dst.reason = 0;

  for (uint8_t i = 0; i < 6; ++i) {
    dst.addr1[i] = frame[4 + i];
    dst.addr2[i] = frame[10 + i];
    dst.addr3[i] = frame[16 + i];
  }

  if (type == 0 && (subtype == 0xC || subtype == 0xA) && frameLen >= 26) {
    dst.reason = static_cast<uint16_t>(frame[24] | (frame[25] << 8));
  }

  qHead = nextHead;
}

void setChannelSafe(uint8_t ch) {
  if (ch < 1) ch = 1;
  if (ch > WIFI_MAX_CHANNELS) ch = WIFI_MAX_CHANNELS;
  wifi_set_channel(ch);
  stats.currentCh = ch;
}

void startPromiscuousMonitoring() {
  WiFi.disconnect();
  WiFi.mode(WIFI_STA);
  wifi_promiscuous_enable(0);
  wifi_set_promiscuous_rx_cb(promiscuousCb);
  wifi_promiscuous_enable(1);

  uint8_t startCh = (guardMode == GuardMode::HOME_GUARD && homeBaseline.valid)
                        ? static_cast<uint8_t>(homeBaseline.channel)
                        : 1;
  setChannelSafe(startCh);
  memset(radarHistory, 0, sizeof(radarHistory));
  stats.alertActive = false;
  strlcpy(stats.alertReason, "OK", sizeof(stats.alertReason));
  monitorPage = MonitorPage::RADAR;
  appState = AppState::MONITORING;
  Serial.printf("[WIDS] Promiscuous mode ON (ch %u)\n", startCh);
}

void stopPromiscuousMonitoring() {
  wifi_promiscuous_enable(0);
}

void drainSnifferQueue() {
  while (qTail != qHead) {
    volatile SniffEvent& src = eventQueue[qTail];
    SniffEvent ev;
    ev.subtype = src.subtype;
    ev.channel = src.channel;
    ev.rssi = src.rssi;
    ev.reason = src.reason;
    memcpy(ev.addr1, const_cast<const uint8_t*>(src.addr1), 6);
    memcpy(ev.addr2, const_cast<const uint8_t*>(src.addr2), 6);
    memcpy(ev.addr3, const_cast<const uint8_t*>(src.addr3), 6);
    qTail = static_cast<uint8_t>((qTail + 1) % EVENT_QUEUE_SIZE);

    const uint8_t type = (ev.subtype >> 4) & 0x03;
    const uint8_t sub = ev.subtype & 0x0F;

    if (type == 2) {
      winData++;
    } else if (type == 0) {
      if (sub == 0xC) {
        winDeauth++;
        stats.lastDeauthRssi = ev.rssi;
        stats.lastReason = ev.reason;
        memcpy(stats.lastDeauthSrc, ev.addr2, 6);
      } else if (sub == 0xA) {
        winDisassoc++;
      } else if (sub == 0x8) {
        winBeacon++;
      } else if (sub == 0x4) {
        winProbe++;
      }
    }
  }
}

void evaluateWindow(uint32_t now) {
  stats.deauthPerSec   = winDeauth;
  stats.disassocPerSec = winDisassoc;
  stats.beaconPerSec   = winBeacon;
  stats.probePerSec    = winProbe;
  stats.dataPerSec     = winData;

  uint32_t score = winDeauth * 4 + winDisassoc * 3 +
                   (winBeacon > BEACON_FLOOD_THR ? (winBeacon - BEACON_FLOOD_THR) : 0);
  radarHistory[radarIdx] = (score > 63) ? 63 : static_cast<uint8_t>(score);
  radarIdx = (radarIdx + 1) % 32;

  if (winDeauth >= DEAUTH_FLOOD_THR) {
    stats.alertActive = true;
    snprintf(stats.alertReason, sizeof(stats.alertReason), "DEAUTH %lu/s", (unsigned long)winDeauth);
    ledOffAtMs = now + 200;
    digitalWrite(PIN_STATUS_LED, LOW);
  } else if (winBeacon >= BEACON_FLOOD_THR) {
    stats.alertActive = true;
    snprintf(stats.alertReason, sizeof(stats.alertReason), "BCN FLD %lu/s", (unsigned long)winBeacon);
  }

  winDeauth = winDisassoc = winBeacon = winProbe = winData = 0;
}

const char* encToShortLabel(uint8_t encType) {
  switch (encType) {
    case ENC_TYPE_NONE: return "OPEN";
    case ENC_TYPE_WEP:  return "WEP";
    case ENC_TYPE_TKIP: return "WPA";
    case ENC_TYPE_CCMP: return "WPA2";
    case ENC_TYPE_AUTO: return "AUTO";
    default:            return "ENC?";
  }
}

bool loadBaseline() {
  if (!fsMounted || !LittleFS.exists(BASELINE_FILE_PATH)) return false;
  File f = LittleFS.open(BASELINE_FILE_PATH, "r");
  if (!f) return false;
  HomeBaseline tmp;
  size_t n = f.read(reinterpret_cast<uint8_t*>(&tmp), sizeof(HomeBaseline));
  f.close();
  if (n == sizeof(HomeBaseline) && tmp.magic == BASELINE_MAGIC && tmp.valid) {
    homeBaseline = tmp;
    hasSavedBaseline = true;
    return true;
  }
  return false;
}

bool saveBaseline(const HomeBaseline& b) {
  if (!fsMounted) return false;
  File f = LittleFS.open(BASELINE_FILE_PATH, "w");
  if (!f) return false;
  size_t n = f.write(reinterpret_cast<const uint8_t*>(&b), sizeof(HomeBaseline));
  f.close();
  return n == sizeof(HomeBaseline);
}

void runWifiScan() {
  stopPromiscuousMonitoring();
  appState = AppState::SCANNING;

  int n = WiFi.scanNetworks(false, true);
  candidateCount = 0;
  if (n > 0) {
    bool used[128] = {false};
    int limit = (n > 128) ? 128 : n;
    for (uint8_t slot = 0; slot < SCAN_MAX_CANDIDATES; ++slot) {
      int bestIdx = -1, bestRssi = -1000;
      for (int i = 0; i < limit; ++i) {
        if (!used[i] && WiFi.RSSI(i) > bestRssi) {
          bestRssi = WiFi.RSSI(i);
          bestIdx = i;
        }
      }
      if (bestIdx < 0) break;
      used[bestIdx] = true;

      ScanCandidate& c = candidates[candidateCount++];
      String s = WiFi.SSID(bestIdx);
      c.isHidden = (s.length() == 0);
      strlcpy(c.ssid, c.isHidden ? "<HIDDEN>" : s.c_str(), sizeof(c.ssid));
      uint8_t* b = WiFi.BSSID(bestIdx);
      if (b) memcpy(c.bssid, b, 6);
      c.rssi = WiFi.RSSI(bestIdx);
      c.channel = WiFi.channel(bestIdx);
      c.encType = WiFi.encryptionType(bestIdx);
    }
  }
  WiFi.scanDelete();
  selectedIdx = 0;
  appState = AppState::SELECT_HOME;
}

void handleShortTap() {
  digitalWrite(PIN_STATUS_LED, LOW);
  ledOffAtMs = millis() + 70;

  if (appState == AppState::SELECT_HOME && candidateCount > 0) {
    selectedIdx = (selectedIdx + 1) % candidateCount;
  } else if (appState == AppState::MONITORING) {
    monitorPage = static_cast<MonitorPage>((static_cast<uint8_t>(monitorPage) + 1) % 3);
  }
}

void handleLongHold() {
  digitalWrite(PIN_STATUS_LED, LOW);
  ledOffAtMs = millis() + 220;

  if (appState == AppState::SELECT_HOME && candidateCount > 0) {
    const ScanCandidate& c = candidates[selectedIdx];
    //memset(&homeBaseline, 0, sizeof(homeBaseline));
    homeBaseline = HomeBaseline{};
    homeBaseline.magic = BASELINE_MAGIC;
    strlcpy(homeBaseline.ssid, c.ssid, sizeof(homeBaseline.ssid));
    memcpy(homeBaseline.bssid, c.bssid, 6);
    homeBaseline.channel = c.channel;
    homeBaseline.encType = c.encType;
    homeBaseline.rssi    = c.rssi;
    homeBaseline.valid   = true;
    saveBaseline(homeBaseline);
    startPromiscuousMonitoring();
  } else if (appState == AppState::MONITORING) {
    if (stats.alertActive) {
      stats.alertActive = false;
      strlcpy(stats.alertReason, "OK", sizeof(stats.alertReason));
    } else {
      guardMode = (guardMode == GuardMode::HOME_GUARD) ? GuardMode::CHANNEL_SWEEP : GuardMode::HOME_GUARD;
      if (guardMode == GuardMode::HOME_GUARD && homeBaseline.valid) {
        setChannelSafe(static_cast<uint8_t>(homeBaseline.channel));
      }
    }
  }
}

void pollFlashButton(uint32_t now) {
  const bool rawLow = (digitalRead(PIN_BTN_FLASH) == LOW);
  if (rawLow != flashBtn.lastRawLow) {
    flashBtn.lastEdgeMs = now;
    flashBtn.lastRawLow = rawLow;
  }
  if ((now - flashBtn.lastEdgeMs) >= BTN_DEBOUNCE_MS && rawLow != flashBtn.stableLow) {
    flashBtn.stableLow = rawLow;
    if (flashBtn.stableLow) {
      flashBtn.pressedAtMs = now;
      flashBtn.longPressFired = false;
    } else if (!flashBtn.longPressFired) {
      handleShortTap();
    }
  }
  if (flashBtn.stableLow && !flashBtn.longPressFired && (now - flashBtn.pressedAtMs >= BTN_LONG_PRESS_MS)) {
    flashBtn.longPressFired = true;
    handleLongHold();
  }
}

void renderOled1() {
  char buf[36];
  u8g2_oled1.clearBuffer();
  u8g2_oled1.drawFrame(0, 0, 128, 64);
  u8g2_oled1.setFont(u8g2_font_6x10_tf);

  if (appState == AppState::SCANNING) {
    u8g2_oled1.drawStr(10, 26, "SCANNING 2.4GHz");
    u8g2_oled1.drawStr(10, 42, "Channels 1-13...");
  } else if (appState == AppState::SELECT_HOME) {
    snprintf(buf, sizeof(buf), "HOME (%d/%d)", candidateCount ? selectedIdx + 1 : 0, candidateCount);
    u8g2_oled1.drawStr(6, 12, buf);
    if (candidateCount > 0) {
      const ScanCandidate& c = candidates[selectedIdx];
      u8g2_oled1.drawStr(5, 26, c.ssid);
      snprintf(buf, sizeof(buf), "CH:%02ld %lddBm %s", (long)c.channel, (long)c.rssi, encToShortLabel(c.encType));
      u8g2_oled1.drawStr(5, 39, buf);
      u8g2_oled1.drawStr(5, 58, "TAP:Next HOLD:Guard");
    }
  } else {
    u8g2_oled1.drawBox(2, 2, 124, 11);
    u8g2_oled1.setDrawColor(0);
    snprintf(buf, sizeof(buf), "%s CH:%02u %s",
             (guardMode == GuardMode::HOME_GUARD) ? "GRD" : "SWP",
             stats.currentCh,
             stats.alertActive ? "ALRT" : "OK");
    u8g2_oled1.drawStr(5, 11, buf);
    u8g2_oled1.setDrawColor(1);

    if (monitorPage == MonitorPage::RADAR) {
      snprintf(buf, sizeof(buf), "DA:%lu BC:%lu PR:%lu",
               (unsigned long)stats.deauthPerSec,
               (unsigned long)stats.beaconPerSec,
               (unsigned long)stats.probePerSec);
      u8g2_oled1.drawStr(5, 24, buf);
      for (uint8_t i = 0; i < 32; ++i) {
        uint8_t idx = (radarIdx + i) % 32;
        uint8_t h = (radarHistory[idx] * 22) / 63;
        if (h > 0) u8g2_oled1.drawBox(5 + i * 3, 51 - h, 2, h);
      }
      u8g2_oled1.drawHLine(4, 52, 120);
      u8g2_oled1.drawStr(5, 61, stats.alertActive ? stats.alertReason : "TAP:View HOLD:Mode");
    } else if (monitorPage == MonitorPage::THREAT) {
      u8g2_oled1.drawStr(5, 24, stats.alertActive ? stats.alertReason : "NO ACTIVE FLOOD");
      snprintf(buf, sizeof(buf), "SRC:%02X:%02X:%02X:%02X",
               stats.lastDeauthSrc[0], stats.lastDeauthSrc[1],
               stats.lastDeauthSrc[2], stats.lastDeauthSrc[3]);
      u8g2_oled1.drawStr(5, 36, buf);
      snprintf(buf, sizeof(buf), "RSSI:%d RSN:%u", stats.lastDeauthRssi, stats.lastReason);
      u8g2_oled1.drawStr(5, 48, buf);
      u8g2_oled1.drawStr(5, 60, "HOLD:Clear/Mode");
    } else {
      u8g2_oled1.drawStr(5, 24, homeBaseline.valid ? homeBaseline.ssid : "NO BASELINE");
      snprintf(buf, sizeof(buf), "CH:%ld %s %lddBm",
               (long)homeBaseline.channel,
               encToShortLabel(homeBaseline.encType),
               (long)homeBaseline.rssi);
      u8g2_oled1.drawStr(5, 36, buf);
      snprintf(buf, sizeof(buf), "HEAP:%u B", ESP.getFreeHeap());
      u8g2_oled1.drawStr(5, 48, buf);
      u8g2_oled1.drawStr(5, 60, "TAP:Radar");
    }
  }
  u8g2_oled1.sendBuffer();
}

void renderOled2() {
  char buf[36];
  u8g2_oled2.clearBuffer();
  u8g2_oled2.drawFrame(0, 0, 128, 64);
  u8g2_oled2.setFont(u8g2_font_6x10_tf);

  u8g2_oled2.drawBox(2, 2, 124, 11);
  u8g2_oled2.setDrawColor(0);
  u8g2_oled2.drawStr(6, 11, stats.alertActive ? "TARGET LOCK" : "FORENSICS IDLE");
  u8g2_oled2.setDrawColor(1);

  snprintf(buf, sizeof(buf), "SRC:%02X:%02X:%02X:%02X:%02X:%02X",
           stats.lastDeauthSrc[0], stats.lastDeauthSrc[1], stats.lastDeauthSrc[2],
           stats.lastDeauthSrc[3], stats.lastDeauthSrc[4], stats.lastDeauthSrc[5]);
  u8g2_oled2.drawStr(5, 25, buf);

  const bool isLocalAdmin = (stats.lastDeauthSrc[0] & 0x02) != 0;
  u8g2_oled2.drawStr(5, 37, isLocalAdmin ? "MAC: RANDOM/LOCAL" : "MAC: UNIVERSAL/OUI");

  int32_t delta = (homeBaseline.valid && stats.lastDeauthRssi > -120)
                      ? (stats.lastDeauthRssi - homeBaseline.rssi)
                      : 0;
  snprintf(buf, sizeof(buf), "RSSI:%d d:%ld RSN:%u",
           stats.lastDeauthRssi, (long)delta, stats.lastReason);
  u8g2_oled2.drawStr(5, 49, buf);

  u8g2_oled2.drawStr(5, 60, stats.alertActive ? stats.alertReason : "HOME WATCH READY");
  u8g2_oled2.sendBuffer();
}

void setup() {
  pinMode(PIN_BTN_FLASH, INPUT_PULLUP);
  pinMode(PIN_STATUS_LED, OUTPUT);
  digitalWrite(PIN_STATUS_LED, HIGH);

  Serial.begin(115200);
  fsMounted = LittleFS.begin();

  Wire.begin(PIN_OLED_SDA, PIN_OLED_SCL);
  Wire.setClock(400000);
  Wire.beginTransmission(0x3C);
  detectedI2cAddr = (Wire.endTransmission() == 0) ? 0x3C : 0x3D;

  u8g2_oled1.setI2CAddress(detectedI2cAddr << 1);
  u8g2_oled1.begin();
  Wire.setClock(400000);

  u8g2_oled2.setI2CAddress(0x3C << 1);
  u8g2_oled2.begin();

  WiFi.persistent(false);
  loadBaseline();
  runWifiScan();
}

void loop() {
  const uint32_t now = millis();
  pollFlashButton(now);

  if (ledOffAtMs && now >= ledOffAtMs) {
    digitalWrite(PIN_STATUS_LED, HIGH);
    ledOffAtMs = 0;
  }

  if (appState == AppState::MONITORING) {
    drainSnifferQueue();

    if (now - lastSecMs >= 1000) {
      lastSecMs = now;
      evaluateWindow(now);
    }

    if (guardMode == GuardMode::CHANNEL_SWEEP && (now - lastHopMs >= HOP_INTERVAL_MS)) {
      lastHopMs = now;
      uint8_t nextCh = (stats.currentCh % WIFI_MAX_CHANNELS) + 1;
      setChannelSafe(nextCh);
    }
  }

  if (now - lastUi1RenderMs >= UI_REFRESH_MS) {
    lastUi1RenderMs = now;
    renderOled1();
  }

  if (now - lastUi2RenderMs >= UI2_REFRESH_MS) {
    lastUi2RenderMs = now;
    renderOled2();
  }
}