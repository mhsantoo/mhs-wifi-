#pragma once

#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/portmacro.h>
#include "app_version.h"

/**
 * Layer 2 per-client packet filter attached to the SoftAP lwIP netif input path.
 * Uses a spinlock-protected flat table so the lwIP RX context never touches
 * LittleFS, Strings, or blocking FreeRTOS mutexes.
 */
struct FwAuthSlot {
  bool     used        = false;
  uint32_t ipNetOrder  = 0;
  uint8_t  mac[6]      = {0};
  bool     blacklisted = false;
  int64_t  expiresEpoch = 0;   // 0 = unlimited
};

struct FwWalledIpSlot {
  bool     used        = false;
  uint32_t ipNetOrder  = 0;
  uint32_t expireMs    = 0;
};

class CaptiveFirewall {
 public:
  bool install();
  bool isInstalled() const { return installed_; }

  void setGatewayIp(uint32_t gwIpNetOrder);
  void syncAuthorizedClient(uint32_t ipNetOrder, const uint8_t mac[6],
                            bool blacklisted, int64_t expiresEpoch);
  void removeClientByIp(uint32_t ipNetOrder);
  void removeClientByMac(const uint8_t mac[6]);
  void clearAllClients();

  void allowWalledGardenIp(uint32_t ipNetOrder, uint32_t ttlSec);
  void sweepExpired();

  // Fast-path queries (safe from any task)
  bool isPacketAllowed(const uint8_t srcMac[6], uint32_t srcIpNet, uint32_t dstIpNet,
                       uint8_t ipProto, uint16_t dstPort);

  uint32_t droppedPackets() const { return droppedPackets_; }
  uint32_t allowedPackets() const { return allowedPackets_; }

  static CaptiveFirewall& instance();

 private:
  bool installed_ = false;
  volatile uint32_t gwIpNet_ = 0;
  volatile uint32_t droppedPackets_ = 0;
  volatile uint32_t allowedPackets_ = 0;
  FwAuthSlot clients_[MAX_SESSIONS + MAX_WHITELIST + MAX_BLACKLIST];
  FwWalledIpSlot walledIps_[MAX_WALLED_IPS];
  portMUX_TYPE mux_ = portMUX_INITIALIZER_UNLOCKED;

  bool isWalledIpLocked(uint32_t ipNetOrder, uint32_t nowMs) const;
};
