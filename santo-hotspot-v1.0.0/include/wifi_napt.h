#pragma once

#include <Arduino.h>
#include <vector>
#include "config_schema.h"
#include "session_mgr.h"

struct ScannedNetwork {
  String  ssid;
  int32_t rssi = -100;
  int32_t channel = 0;
  uint8_t authMode = 0;
};

class WifiNaptManager {
 public:
  bool begin(const AppConfig& cfg, SessionManager& sessions);
  void tick();

  bool connectSta(const String& ssid, const String& pass);
  bool reconfigureAp(const String& ssid, const String& pass, uint8_t maxConn);
  std::vector<ScannedNetwork> scanNetworks();

  bool isWanUp() const { return wanUp_; }
  bool isNaptActive() const { return naptActive_; }
  bool isNtpSynced() const { return ntpSynced_; }
  String staIpStr() const;
  String apIpStr() const;
  uint32_t apIpNetOrder() const;
  uint32_t upstreamDnsNetOrder() const;
  int32_t staRssi() const;
  uint8_t apClientCount() const;

  void setNtpConfig(int32_t gmtOffsetSec);

  // Event callback hook invoked from Arduino Network.onEvent
  void handleNetworkEvent(arduino_event_id_t event, arduino_event_info_t info);

 private:
  SessionManager* sessions_ = nullptr;
  AppConfig cfg_;
  volatile bool wanUp_ = false;
  volatile bool naptActive_ = false;
  volatile bool ntpStarted_ = false;
  volatile bool ntpSynced_ = false;
  uint32_t lastReconnectMs_ = 0;
  uint32_t reconnectBackoffMs_ = 5000UL;
  uint32_t lastNtpCheckMs_ = 0;
  int32_t gmtOffsetSec_ = 21600;

  void applyDhcpOption114();
};
