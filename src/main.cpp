#include <Arduino.h>
#include <Wire.h>
#include <ESP8266WiFi.h>
#include <U8g2lib.h>
#include "config.h"

#if OLED_USE_SH1106
U8G2_SH1106_128X64_NONAME_F_HW_I2C u8g2(U8G2_R0, U8X8_PIN_NONE, PIN_OLED_SCL, PIN_OLED_SDA);
constexpr const char* OLED_DRV_NAME = "SH1106";
#else
U8G2_SSD1306_128X64_NONAME_F_HW_I2C u8g2(U8G2_R0, U8X8_PIN_NONE, PIN_OLED_SCL, PIN_OLED_SDA);
constexpr const char* OLED_DRV_NAME = "SSD1306";
#endif

struct ButtonState {
  bool stableLow       = false;
  bool lastRawLow      = false;
  bool longPressFired  = false;
  uint32_t lastEdgeMs  = 0;
  uint32_t pressedAtMs = 0;
};

static ButtonState flashBtn;
static uint8_t detectedI2cAddr = 0x00;
static uint16_t shortPressCount = 0;
static uint16_t longPressCount  = 0;
static const char* lastEventTag = "NONE";

static bool ledActive          = false;
static uint32_t ledStartMs     = 0;
static uint32_t ledDurationMs  = 0;
static uint32_t lastUiRenderMs = 0;

void pulseStatusLed(uint32_t durationMs) {
  digitalWrite(PIN_STATUS_LED, LOW); // Active-LOW ON
  ledActive     = true;
  ledStartMs    = millis();
  ledDurationMs = durationMs;
}

void updateStatusLed(uint32_t now) {
  if (ledActive && (now - ledStartMs >= ledDurationMs)) {
    digitalWrite(PIN_STATUS_LED, HIGH); // Active-LOW OFF
    ledActive = false;
  }
}

uint8_t scanI2cBus() {
  uint8_t found = 0x00;
  Serial.println(F("\n[I2C] Scanning bus (SDA=GPIO4/D2, SCL=GPIO5/D1)..."));
  for (uint8_t addr = 0x08; addr <= 0x77; ++addr) {
    Wire.beginTransmission(addr);
    if (Wire.endTransmission() == 0) {
      Serial.printf("[I2C] Found device at 0x%02X\n", addr);
      if (found == 0x00 || addr == 0x3C || addr == 0x3D) {
        found = addr;
      }
    }
  }
  if (found == 0x00) {
    Serial.println(F("[I2C] WARNING: No I2C device responded! Check VCC/GND/SCL/SDA jumpers."));
  }
  return found;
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
      flashBtn.pressedAtMs    = now;
      flashBtn.longPressFired = false;
    } else if (!flashBtn.longPressFired) {
      shortPressCount++;
      lastEventTag = "SHORT TAP";
      pulseStatusLed(80);
      Serial.printf("[BTN] Short press #%u\n", shortPressCount);
    }
  }

  if (flashBtn.stableLow && !flashBtn.longPressFired &&
      (now - flashBtn.pressedAtMs >= BTN_LONG_PRESS_MS)) {
    flashBtn.longPressFired = true;
    longPressCount++;
    lastEventTag = "LONG HOLD";
    pulseStatusLed(250);
    Serial.printf("[BTN] Long press #%u (>= %u ms)\n", longPressCount, (uint16_t)BTN_LONG_PRESS_MS);
  }
}

void renderDiagnostics(uint32_t now) {
  char lineBuf[32];
  u8g2.clearBuffer();

  // 1px outer alignment frame: all 4 edges must be crisp and visible
  u8g2.drawFrame(0, 0, 128, 64);

  // Inverted title banner
  u8g2.drawBox(2, 2, 124, 11);
  u8g2.setDrawColor(0);
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(10, 11, "WIDS BRING-UP [M1]");
  u8g2.setDrawColor(1);

  // I2C + Driver status
  snprintf(lineBuf, sizeof(lineBuf), "I2C:0x%02X DRV:%s", detectedI2cAddr, OLED_DRV_NAME);
  u8g2.drawStr(5, 24, lineBuf);

  // Free Heap RAM check
  snprintf(lineBuf, sizeof(lineBuf), "FREE RAM: %u B", ESP.getFreeHeap());
  u8g2.drawStr(5, 35, lineBuf);

  // Live FLASH button state
  if (flashBtn.stableLow) {
    snprintf(lineBuf, sizeof(lineBuf), "BTN: HELD (%u ms)", (uint16_t)(now - flashBtn.pressedAtMs));
  } else {
    snprintf(lineBuf, sizeof(lineBuf), "LAST: %s", lastEventTag);
  }
  u8g2.drawStr(5, 47, lineBuf);

  // Short / Long counters
  snprintf(lineBuf, sizeof(lineBuf), "TAP:%u   HOLD:%u", shortPressCount, longPressCount);
  u8g2.drawStr(5, 59, lineBuf);

  u8g2.sendBuffer();
}

void setup() {
  pinMode(PIN_BTN_FLASH, INPUT_PULLUP);
  pinMode(PIN_STATUS_LED, OUTPUT);
  digitalWrite(PIN_STATUS_LED, HIGH); // LED off

  Serial.begin(115200);
  delay(200);
  Serial.println(F("\n=== ESP8266 WIDS Defender - Milestone 1 Bring-Up ==="));

  // Keep Wi-Fi idle during Milestone 1 while verifying radio MAC readout
  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  Serial.printf("[WIFI] Radio MAC: %s | Free Heap: %u B\n",
                WiFi.macAddress().c_str(), ESP.getFreeHeap());

  Wire.begin(PIN_OLED_SDA, PIN_OLED_SCL);
  Wire.setClock(400000);
  detectedI2cAddr = scanI2cBus();

  const uint8_t targetAddr = (detectedI2cAddr != 0x00) ? detectedI2cAddr : 0x3C;
  u8g2.setI2CAddress(targetAddr << 1); // U8g2 expects 8-bit shifted address
  u8g2.begin();
  Wire.setClock(400000); // Re-assert 400 kHz fast I2C after u8g2 init

  pulseStatusLed(150);
}

void loop() {
  const uint32_t now = millis();
  pollFlashButton(now);
  updateStatusLed(now);

  if (detectedI2cAddr != 0x00 && (now - lastUiRenderMs >= UI_REFRESH_MS)) {
    lastUiRenderMs = now;
    renderDiagnostics(now);
  }
}