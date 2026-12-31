#pragma once
#include <Arduino.h>

// --- Hardware Pins (LoLin ESP8266 NodeMCU) ---
constexpr uint8_t PIN_OLED_SCL   = 5;  // D1 (GPIO5)
constexpr uint8_t PIN_OLED_SDA   = 4;  // D2 (GPIO4)
constexpr uint8_t PIN_BTN_FLASH  = 0;  // D3 (GPIO0) - Active-LOW FLASH button
constexpr uint8_t PIN_STATUS_LED = 2;  // D4 (GPIO2) - Active-LOW ESP8266MOD blue LED

// --- Display Controller Switch ---
// 0 = SSD1306 (most common 0.96" 128x64)
// 1 = SH1106  (use if left border clips & a 2px noise strip appears on the right)
#define OLED_USE_SH1106 0

// --- Button Timing (Option B UX) ---
constexpr uint32_t BTN_DEBOUNCE_MS   = 35;
constexpr uint32_t BTN_LONG_PRESS_MS = 800;

// --- UI Refresh Interval ---
constexpr uint32_t UI_REFRESH_MS     = 50;  // ~20 FPS