#pragma once

#include <Arduino.h>
#include <vector>
#include "app_version.h"
#include "config_schema.h"
#include "session_mgr.h"
#include "wifi_napt.h"

/**
 * Non-blocking multiplexed selective DNS server (UDP :53).
 *
 * NOTE on DHCP: ESP-IDF's built-in SoftAP dhcps owns UDP :67 on 192.168.4.1
 * and advertises RFC 8910 Option 114 via WifiNaptManager::applyDhcpOption114().
 * This avoids port-:67 socket conflicts while enforcing selective DNS redirection.
 */
class DhcpDnsServer {
 public:
  bool begin(SessionManager& sessions, WifiNaptManager& wifi, const AppConfig& cfg);
  void updateAllowedDomains(const String& commaSeparatedPatterns);
  void tick(); // Called rapidly from Core 0 networking task
  void stop();

 private:
  struct PendingQuery {
    bool     used       = false;
    uint16_t origId     = 0;
    uint16_t relayId    = 0;
    uint32_t clientIp   = 0;
    uint16_t clientPort = 0;
    uint32_t sentAtMs   = 0;
    bool     isWalledGarden = false;
  };

  SessionManager* sessions_ = nullptr;
  WifiNaptManager* wifi_ = nullptr;
  int listenSock_ = -1;
  int upstreamSock_ = -1;
  uint16_t nextRelayId_ = 1;
  PendingQuery pending_[24];
  std::vector<String> walledPatterns_;
  portMUX_TYPE patMux_ = portMUX_INITIALIZER_UNLOCKED;

  bool isDomainWalled(const String& fqdn);
  bool parseDnsQuery(const uint8_t* buf, size_t len, String& outName,
                     uint16_t& outQtype, uint16_t& outQclass, size_t& outQEnd);
  void sendPortalARecord(const uint8_t* req, size_t reqLen, size_t qEnd,
                         uint32_t clientIp, uint16_t clientPort, uint32_t apIpNet);
  void sendEmptyReply(const uint8_t* req, size_t reqLen, size_t qEnd,
                      uint32_t clientIp, uint16_t clientPort, uint8_t rcode);
  void forwardUpstream(const uint8_t* req, size_t reqLen, size_t qEnd, uint32_t clientIp,
                       uint16_t clientPort, bool isWalledGarden);
  void drainUpstreamReplies();
  void harvestWalledGardenIps(const uint8_t* resp, size_t len);
  void expirePending();
};
