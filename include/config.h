#pragma once
#include <Arduino.h>

// --- Hardware Pins (LoLin ESP8266 NodeMCU) ---
constexpr uint8_t PIN_OLED_SCL   = 5;  // D1 (GPIO5) - OLED #1 HW I2C clock
constexpr uint8_t PIN_OLED_SDA   = 4;  // D2 (GPIO4) - OLED #1 HW I2C data
constexpr uint8_t PIN_OLED2_SCL  = 14; // D5 (GPIO14) - OLED #2 SW I2C clock
constexpr uint8_t PIN_OLED2_SDA  = 12; // D6 (GPIO12) - OLED #2 SW I2C data
constexpr uint8_t PIN_BTN_FLASH  = 0;  // D3 (GPIO0) - Active-LOW FLASH button
constexpr uint8_t PIN_STATUS_LED = 2;  // D4 (GPIO2) - Active-LOW ESP8266MOD blue LED

// --- Display Controller Switch ---
// 0 = SSD1306 (confirmed on bench for OLED #1)
// 1 = SH1106
#define OLED_USE_SH1106 0

// --- Button Timing (Option B UX) ---
constexpr uint32_t BTN_DEBOUNCE_MS   = 35;
constexpr uint32_t BTN_LONG_PRESS_MS = 800;
constexpr uint32_t RESCAN_HOLD_MS    = 1500;

// --- UI & Timing ---
constexpr uint32_t UI_REFRESH_MS        = 50;    // OLED #1 refresh (~20 FPS)
constexpr uint32_t UI2_REFRESH_MS       = 200;   // OLED #2 SW I2C throttle
constexpr uint32_t HOP_INTERVAL_MS      = 220;
constexpr uint32_t DEAUTH_FLOOD_THR     = 8;     // pkt/s
constexpr uint32_t BEACON_FLOOD_THR    = 60;    // pkt/s

// --- Baseline & Scan ---
constexpr uint8_t  WIFI_MAX_CHANNELS    = 13;
constexpr uint8_t  SCAN_MAX_CANDIDATES  = 16;
constexpr char     BASELINE_FILE_PATH[] = "/baseline.json";
constexpr uint32_t BASELINE_MAGIC       = 0x57494432; // "WID2"
