#pragma once
#include <Arduino.h>

struct HomeBaseline {
  uint32_t magic          = 0;
  char     ssid[33]       = {0};
  uint8_t  bssid[6]       = {0};
  int32_t  channel        = 0;
  uint8_t  encType        = 0;      // wl_enc_type
  int32_t  rssi           = -127;
  uint8_t  cloneCount     = 0;      // Extra BSSIDs matching SSID at baseline time
  bool     valid          = false;
};

struct ScanCandidate {
  char     ssid[33]       = {0};
  uint8_t  bssid[6]       = {0};
  int32_t  rssi           = -127;
  int32_t  channel        = 0;
  uint8_t  encType        = 0;
  bool     isHidden       = false;
};
