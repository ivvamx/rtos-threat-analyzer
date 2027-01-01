#pragma once
#include <Arduino.h>

enum class GuardMode : uint8_t {
  HOME_GUARD,
  CHANNEL_SWEEP
};

struct SniffEvent {
  uint8_t  subtype   = 0;      // 802.11 FC subtype (0x4, 0x8, 0xA, 0xC)
  uint8_t  channel   = 0;
  int8_t   rssi      = -127;
  uint16_t reason    = 0;      // Deauth/Disassoc reason code if present
  uint8_t  addr1[6]  = {0};    // Receiver / DA
  uint8_t  addr2[6]  = {0};    // Transmitter / SA
  uint8_t  addr3[6]  = {0};    // BSSID
};

struct TrafficStats {
  uint32_t deauthPerSec    = 0;
  uint32_t disassocPerSec  = 0;
  uint32_t beaconPerSec    = 0;
  uint32_t probePerSec     = 0;
  uint32_t dataPerSec      = 0;
  uint8_t  currentCh       = 1;
  int8_t   lastDeauthRssi  = -127;
  uint8_t  lastDeauthSrc[6]= {0};
  uint16_t lastReason      = 0;
  bool     alertActive     = false;
  char     alertReason[24] = "OK";
};

struct SdkRxCtrl {
  signed rssi : 8;
  unsigned rate : 4;
  unsigned is_group : 1;
  unsigned : 1;
  unsigned sig_mode : 2;
  unsigned legacy_length : 12;
  unsigned damatch0 : 1;
  unsigned damatch1 : 1;
  unsigned bssidmatch0 : 1;
  unsigned bssidmatch1 : 1;
  unsigned MCS : 7;
  unsigned CWB : 1;
  unsigned HT_length : 16;
  unsigned Smoothing : 1;
  unsigned Not_Sounding : 1;
  unsigned : 1;
  unsigned Aggregation : 1;
  unsigned STBC : 2;
  unsigned FEC_CODING : 1;
  unsigned SGI : 1;
  unsigned rxend_state : 8;
  unsigned ampdu_cnt : 8;
  unsigned channel : 4;
  unsigned : 12;
};

struct SdkSnifferPkt {
  SdkRxCtrl rx_ctrl;
  uint8_t payload[0];
};