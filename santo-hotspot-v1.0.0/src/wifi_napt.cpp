#include "wifi_napt.h"
#include "app_version.h"
#include "captive_firewall.h"

#include <WiFi.h>
#include <esp_netif.h>
#include <esp_wifi.h>
#include <time.h>

namespace {
WifiNaptManager* s_instance = nullptr;

void globalNetworkEvent(arduino_event_id_t event, arduino_event_info_t info) {
  if (s_instance) s_instance->handleNetworkEvent(event, info);
}
} // namespace

bool WifiNaptManager::begin(const AppConfig& cfg, SessionManager& sessions) {
  s_instance = this;
  sessions_ = &sessions;
  cfg_ = cfg;
  gmtOffsetSec_ = cfg.gmtOffsetSec;

  Network.onEvent(globalNetworkEvent);
  WiFi.persistent(false);
  WiFi.setAutoReconnect(false); // Controlled exponential backoff in tick()
  WiFi.mode(WIFI_AP_STA);

  // Configure SoftAP IP, Gateway, Subnet, Lease start, and DNS (pointing to 192.168.4.1)
  IPAddress apIp(AP_SUBNET_A, AP_SUBNET_B, AP_SUBNET_C, AP_GW_OCTET);
  IPAddress apMask(255, 255, 255, 0);
  IPAddress leaseStart(AP_SUBNET_A, AP_SUBNET_B, AP_SUBNET_C, AP_LEASE_START);

  WiFi.AP.begin();
  WiFi.AP.config(apIp, apIp, apMask, leaseStart, apIp);

  bool ok = reconfigureAp(cfg.apSsid, cfg.apPass, cfg.apMaxConn);
  if (!ok) {
    Serial.println("[AP] Failed to create SoftAP!");
    return false;
  }

  CaptiveFirewall::instance().setGatewayIp(static_cast<uint32_t>(apIp));
  CaptiveFirewall::instance().install();
  applyDhcpOption114();

  if (!cfg.staSsid.isEmpty()) {
    connectSta(cfg.staSsid, cfg.staPass);
  }
  return true;
}

void WifiNaptManager::applyDhcpOption114() {
#ifdef ESP_NETIF_CAPTIVEPORTAL_URI
  esp_netif_t* apNetif = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
  if (!apNetif) return;

  String uri = String("http://") + apIpStr() + "/capport";
  esp_netif_dhcps_stop(apNetif);
  esp_err_t err = esp_netif_dhcps_option(
      apNetif,
      ESP_NETIF_OP_SET,
      ESP_NETIF_CAPTIVEPORTAL_URI,
      const_cast<char*>(uri.c_str()),
      uri.length() + 1);
  esp_netif_dhcps_start(apNetif);
  Serial.printf("[DHCP] Option 114 (%s) -> %s\n",
                uri.c_str(), (err == ESP_OK) ? "OK" : esp_err_to_name(err));
#else
  Serial.println("[DHCP] ESP_NETIF_CAPTIVEPORTAL_URI unavailable in this IDF build; HTTP probes remain active.");
#endif
}

bool WifiNaptManager::reconfigureAp(const String& ssid, const String& pass, uint8_t maxConn) {
  cfg_.apSsid = ssid.isEmpty() ? String(FW_BRAND) : ssid;
  cfg_.apPass = pass;
  cfg_.apMaxConn = (maxConn < 1) ? 1 : (maxConn > 15 ? 15 : maxConn);

  bool ok = false;
  if (cfg_.apPass.length() >= 8) {
    ok = WiFi.AP.create(cfg_.apSsid.c_str(), cfg_.apPass.c_str(), 1, 0, cfg_.apMaxConn);
  } else {
    ok = WiFi.AP.create(cfg_.apSsid.c_str(), nullptr, 1, 0, cfg_.apMaxConn);
  }
  if (ok) {
    WiFi.AP.waitStatusBits(ESP_NETIF_STARTED_BIT, 2000);
    Serial.printf("[AP] SoftAP '%s' ready on %s (max=%u)\n",
                  cfg_.apSsid.c_str(), apIpStr().c_str(), cfg_.apMaxConn);
  }
  return ok;
}

bool WifiNaptManager::connectSta(const String& ssid, const String& pass) {
  cfg_.staSsid = ssid;
  cfg_.staPass = pass;
  reconnectBackoffMs_ = 5000UL;
  lastReconnectMs_ = millis();

  if (ssid.isEmpty()) {
    WiFi.disconnect(false, false);
    wanUp_ = false;
    return true;
  }
  Serial.printf("[STA] Connecting to '%s'...\n", ssid.c_str());
  WiFi.disconnect(false, false);
  WiFi.begin(ssid.c_str(), pass.c_str());
  return true;
}

std::vector<ScannedNetwork> WifiNaptManager::scanNetworks() {
  std::vector<ScannedNetwork> list;
  int n = WiFi.scanNetworks(false, false, false, 200);
  if (n <= 0) return list;
  for (int i = 0; i < n && list.size() < 24; ++i) {
    ScannedNetwork item;
    item.ssid = WiFi.SSID(i);
    if (item.ssid.isEmpty()) continue;
    item.rssi = WiFi.RSSI(i);
    item.channel = WiFi.channel(i);
    item.authMode = static_cast<uint8_t>(WiFi.encryptionType(i));
    list.push_back(item);
  }
  WiFi.scanDelete();
  return list;
}

void WifiNaptManager::setNtpConfig(int32_t gmtOffsetSec) {
  gmtOffsetSec_ = gmtOffsetSec;
  if (ntpStarted_) {
    configTime(gmtOffsetSec_, 0, NTP_SERVER_1, NTP_SERVER_2);
  }
}

void WifiNaptManager::handleNetworkEvent(arduino_event_id_t event, arduino_event_info_t info) {
  switch (event) {
    case ARDUINO_EVENT_WIFI_STA_GOT_IP:
      wanUp_ = true;
      reconnectBackoffMs_ = 5000UL;
      Serial.printf("[STA] Connected! IP=%s GW=%s DNS=%s\n",
                    WiFi.localIP().toString().c_str(),
                    WiFi.gatewayIP().toString().c_str(),
                    WiFi.dnsIP(0).toString().c_str());
      if (!naptActive_) {
        naptActive_ = WiFi.AP.enableNAPT(true);
        Serial.printf("[AP] NAPT enable -> %s\n", naptActive_ ? "OK" : "FAIL");
      }
      if (!ntpStarted_) {
        configTime(gmtOffsetSec_, 0, NTP_SERVER_1, NTP_SERVER_2);
        ntpStarted_ = true;
        Serial.println("[NTP] Sync requested.");
      }
      break;

    case ARDUINO_EVENT_WIFI_STA_LOST_IP:
    case ARDUINO_EVENT_WIFI_STA_DISCONNECTED:
      wanUp_ = false;
      if (naptActive_) {
        WiFi.AP.enableNAPT(false);
        naptActive_ = false;
      }
      Serial.println("[STA] Upstream disconnected; NAPT disabled.");
      break;

    case ARDUINO_EVENT_WIFI_AP_STAIPASSIGNED:
      if (sessions_) {
        uint32_t ipNet = info.wifi_ap_staipassigned.ip.addr;
        const uint8_t* mac = info.wifi_ap_staipassigned.mac;
        sessions_->registerClientBinding(mac, ipNet);
        Serial.printf("[AP] Lease %s -> %s\n",
                      macBytesToStr(mac).c_str(), formatIpU32(ipNet).c_str());
      }
      break;

    case ARDUINO_EVENT_WIFI_AP_STADISCONNECTED:
      if (sessions_) {
        sessions_->removeClientBinding(info.wifi_ap_stadisconnected.mac);
      }
      break;

    default:
      break;
  }
}

void WifiNaptManager::tick() {
  uint32_t now = millis();

  // Check NTP sync state
  if (now - lastNtpCheckMs_ >= 2000UL) {
    lastNtpCheckMs_ = now;
    bool synced = isTimeSynced();
    if (synced && !ntpSynced_) {
      ntpSynced_ = true;
      Serial.printf("[NTP] Synced epoch=%lld\n", static_cast<long long>(currentEpoch()));
    }
  }

  // Controlled reconnect backoff when STA configured but down
  if (!wanUp_ && !cfg_.staSsid.isEmpty()) {
    if (now - lastReconnectMs_ >= reconnectBackoffMs_) {
      lastReconnectMs_ = now;
      Serial.printf("[STA] Reconnect attempt to '%s' (backoff=%lus)...\n",
                    cfg_.staSsid.c_str(), reconnectBackoffMs_ / 1000UL);
      WiFi.begin(cfg_.staSsid.c_str(), cfg_.staPass.c_str());
      reconnectBackoffMs_ = (reconnectBackoffMs_ < 60000UL) ? (reconnectBackoffMs_ * 2UL) : 60000UL;
    }
  }
}

String WifiNaptManager::staIpStr() const {
  return wanUp_ ? WiFi.localIP().toString() : String("0.0.0.0");
}

String WifiNaptManager::apIpStr() const {
  IPAddress ip(AP_SUBNET_A, AP_SUBNET_B, AP_SUBNET_C, AP_GW_OCTET);
  return ip.toString();
}

uint32_t WifiNaptManager::apIpNetOrder() const {
  IPAddress ip(AP_SUBNET_A, AP_SUBNET_B, AP_SUBNET_C, AP_GW_OCTET);
  return static_cast<uint32_t>(ip);
}

uint32_t WifiNaptManager::upstreamDnsNetOrder() const {
  if (wanUp_) {
    IPAddress dns = WiFi.dnsIP(0);
    if (static_cast<uint32_t>(dns) != 0) return static_cast<uint32_t>(dns);
    IPAddress gw = WiFi.gatewayIP();
    if (static_cast<uint32_t>(gw) != 0) return static_cast<uint32_t>(gw);
  }
  return static_cast<uint32_t>(IPAddress(1, 1, 1, 1));
}

int32_t WifiNaptManager::staRssi() const {
  return wanUp_ ? WiFi.RSSI() : 0;
}

uint8_t WifiNaptManager::apClientCount() const {
  return static_cast<uint8_t>(WiFi.softAPgetStationNum());
}
