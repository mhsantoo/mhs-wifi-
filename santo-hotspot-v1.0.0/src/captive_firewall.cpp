#include "captive_firewall.h"
#include "config_schema.h"

#include <string.h>

#if ENABLE_LWIP_L2_FILTER
#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include <lwip/etharp.h>
#include <lwip/ip4.h>
#include <lwip/netif.h>
#include <lwip/pbuf.h>
#include <lwip/prot/ethernet.h>
#include <lwip/prot/ip.h>
#include <lwip/prot/ip4.h>
#include <lwip/def.h>
#endif

namespace {
#if ENABLE_LWIP_L2_FILTER
static netif_input_fn s_origApInput = nullptr;
static struct netif*  s_apNetif     = nullptr;

static err_t santoApNetifInputHook(struct pbuf* p, struct netif* inp) {
  if (!p || !s_origApInput) return ERR_VAL;

  if (p->tot_len >= SIZEOF_ETH_HDR) {
    uint8_t hdr[SIZEOF_ETH_HDR + 40]; // Ethernet (14) + IPv4 w/ opts up to 20 + L4 ports (4+)
    const uint16_t ethCopyLen = (p->tot_len < sizeof(hdr)) ? p->tot_len : sizeof(hdr);
    pbuf_copy_partial(p, hdr, ethCopyLen, 0);

    uint16_t ethType = (static_cast<uint16_t>(hdr[12]) << 8) | hdr[13];
    if (ethType == ETHTYPE_IP && ethCopyLen >= SIZEOF_ETH_HDR + 20) {
      const uint8_t* srcMac = hdr + 6;
      const uint8_t* ipPtr  = hdr + SIZEOF_ETH_HDR;
      uint8_t ihlBytes = (ipPtr[0] & 0x0FU) * 4U;
      if (ihlBytes >= 20 && ethCopyLen >= SIZEOF_ETH_HDR + ihlBytes) {
        uint8_t  proto = ipPtr[9];
        uint32_t srcIp = 0;
        uint32_t dstIp = 0;
        memcpy(&srcIp, ipPtr + 12, 4);
        memcpy(&dstIp, ipPtr + 16, 4);

        uint16_t dstPort = 0;
        if ((proto == IP_PROTO_TCP || proto == IP_PROTO_UDP) &&
            ethCopyLen >= SIZEOF_ETH_HDR + ihlBytes + 4) {
          const uint8_t* l4 = ipPtr + ihlBytes;
          dstPort = (static_cast<uint16_t>(l4[2]) << 8) | l4[3];
        }

        if (!CaptiveFirewall::instance().isPacketAllowed(srcMac, srcIp, dstIp, proto, dstPort)) {
          pbuf_free(p);
          return ERR_OK; // Silently dropped by Layer 2 captive policy
        }
      }
    }
  }

  return s_origApInput(p, inp);
}
#endif
} // namespace

CaptiveFirewall& CaptiveFirewall::instance() {
  static CaptiveFirewall inst;
  return inst;
}

bool CaptiveFirewall::install() {
#if ENABLE_LWIP_L2_FILTER
  if (installed_) return true;
  esp_netif_t* apEspNetif = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
  if (!apEspNetif) {
    Serial.println("[FW] WIFI_AP_DEF netif not ready yet.");
    return false;
  }
  struct netif* lwipNetif = static_cast<struct netif*>(esp_netif_get_netif_impl(apEspNetif));
  if (!lwipNetif || !lwipNetif->input) {
    Serial.println("[FW] lwIP netif implementation unavailable.");
    return false;
  }
  if (lwipNetif->input == santoApNetifInputHook) {
    installed_ = true;
    return true;
  }
  s_apNetif = lwipNetif;
  s_origApInput = lwipNetif->input;
  lwipNetif->input = santoApNetifInputHook;
  installed_ = true;
  Serial.println("[FW] Layer 2 per-client lwIP filter installed on WIFI_AP_DEF.");
  return true;
#else
  Serial.println("[FW] Layer 2 filter disabled at build time (DNS-only fallback).");
  return false;
#endif
}

void CaptiveFirewall::setGatewayIp(uint32_t gwIpNetOrder) {
  portENTER_CRITICAL(&mux_);
  gwIpNet_ = gwIpNetOrder;
  portEXIT_CRITICAL(&mux_);
}

void CaptiveFirewall::syncAuthorizedClient(uint32_t ipNetOrder, const uint8_t mac[6],
                                           bool blacklisted, int64_t expiresEpoch) {
  if (ipNetOrder == 0) return;
  portENTER_CRITICAL(&mux_);
  constexpr size_t CAP = sizeof(clients_) / sizeof(clients_[0]);
  int matchIdx = -1;
  int freeIdx = -1;
  for (size_t i = 0; i < CAP; ++i) {
    if (clients_[i].used) {
      if (clients_[i].ipNetOrder == ipNetOrder || memcmp(clients_[i].mac, mac, 6) == 0) {
        matchIdx = static_cast<int>(i);
        break;
      }
    } else if (freeIdx == -1) {
      freeIdx = static_cast<int>(i);
    }
  }
  int target = (matchIdx >= 0) ? matchIdx : freeIdx;
  if (target >= 0) {
    clients_[target].used = true;
    clients_[target].ipNetOrder = ipNetOrder;
    memcpy(clients_[target].mac, mac, 6);
    clients_[target].blacklisted = blacklisted;
    clients_[target].expiresEpoch = expiresEpoch;
  }
  portEXIT_CRITICAL(&mux_);
}

void CaptiveFirewall::removeClientByIp(uint32_t ipNetOrder) {
  portENTER_CRITICAL(&mux_);
  constexpr size_t CAP = sizeof(clients_) / sizeof(clients_[0]);
  for (size_t i = 0; i < CAP; ++i) {
    if (clients_[i].used && clients_[i].ipNetOrder == ipNetOrder) {
      clients_[i] = FwAuthSlot{};
    }
  }
  portEXIT_CRITICAL(&mux_);
}

void CaptiveFirewall::removeClientByMac(const uint8_t mac[6]) {
  portENTER_CRITICAL(&mux_);
  constexpr size_t CAP = sizeof(clients_) / sizeof(clients_[0]);
  for (size_t i = 0; i < CAP; ++i) {
    if (clients_[i].used && memcmp(clients_[i].mac, mac, 6) == 0) {
      clients_[i] = FwAuthSlot{};
    }
  }
  portEXIT_CRITICAL(&mux_);
}

void CaptiveFirewall::clearAllClients() {
  portENTER_CRITICAL(&mux_);
  constexpr size_t CAP = sizeof(clients_) / sizeof(clients_[0]);
  for (size_t i = 0; i < CAP; ++i) clients_[i] = FwAuthSlot{};
  portEXIT_CRITICAL(&mux_);
}

void CaptiveFirewall::allowWalledGardenIp(uint32_t ipNetOrder, uint32_t ttlSec) {
  if (ipNetOrder == 0) return;
  uint32_t clamped = ttlSec < 30 ? 30 : (ttlSec > 3600 ? 3600 : ttlSec);
  uint32_t expMs = millis() + clamped * 1000UL;

  portENTER_CRITICAL(&mux_);
  int matchIdx = -1;
  int freeIdx = -1;
  uint32_t now = millis();
  for (size_t i = 0; i < MAX_WALLED_IPS; ++i) {
    if (walledIps_[i].used) {
      if (walledIps_[i].ipNetOrder == ipNetOrder) { matchIdx = static_cast<int>(i); break; }
      if (static_cast<int32_t>(now - walledIps_[i].expireMs) >= 0) {
        walledIps_[i].used = false;
        if (freeIdx == -1) freeIdx = static_cast<int>(i);
      }
    } else if (freeIdx == -1) {
      freeIdx = static_cast<int>(i);
    }
  }
  int target = (matchIdx >= 0) ? matchIdx : (freeIdx >= 0 ? freeIdx : 0);
  walledIps_[target].used = true;
  walledIps_[target].ipNetOrder = ipNetOrder;
  walledIps_[target].expireMs = expMs;
  portEXIT_CRITICAL(&mux_);
}

void CaptiveFirewall::sweepExpired() {
  int64_t nowEpoch = currentEpoch();
  uint32_t nowMs = millis();

  portENTER_CRITICAL(&mux_);
  constexpr size_t CAP = sizeof(clients_) / sizeof(clients_[0]);
  for (size_t i = 0; i < CAP; ++i) {
    if (clients_[i].used && !clients_[i].blacklisted &&
        clients_[i].expiresEpoch > 0 && nowEpoch > 1700000000LL &&
        nowEpoch >= clients_[i].expiresEpoch) {
      clients_[i] = FwAuthSlot{};
    }
  }
  for (size_t i = 0; i < MAX_WALLED_IPS; ++i) {
    if (walledIps_[i].used && static_cast<int32_t>(nowMs - walledIps_[i].expireMs) >= 0) {
      walledIps_[i] = FwWalledIpSlot{};
    }
  }
  portEXIT_CRITICAL(&mux_);
}

bool CaptiveFirewall::isWalledIpLocked(uint32_t ipNetOrder, uint32_t nowMs) const {
  for (size_t i = 0; i < MAX_WALLED_IPS; ++i) {
    if (walledIps_[i].used && walledIps_[i].ipNetOrder == ipNetOrder &&
        static_cast<int32_t>(walledIps_[i].expireMs - nowMs) > 0) {
      return true;
    }
  }
  return false;
}

bool CaptiveFirewall::isPacketAllowed(const uint8_t srcMac[6], uint32_t srcIpNet,
                                      uint32_t dstIpNet, uint8_t ipProto, uint16_t dstPort) {
  const uint32_t nowMs = millis();
  const int64_t nowEpoch = currentEpoch();

  // Always allow DHCP discovery/request (UDP dst port 67)
  if (ipProto == 17 && dstPort == 67) {
    allowedPackets_++;
    return true;
  }

  // Always allow limited broadcast (255.255.255.255) & multicast (224.0.0.0/4) for DHCP/mDNS sanity
  const uint8_t* dstBytes = reinterpret_cast<const uint8_t*>(&dstIpNet);
  if (dstIpNet == 0xFFFFFFFFU || (dstBytes[0] >= 224 && dstBytes[0] <= 239)) {
    allowedPackets_++;
    return true;
  }

  bool allow = false;
  bool isBlacklisted = false;
  bool isAuthed = false;
  bool ipSpoofed = false;

  portENTER_CRITICAL(&mux_);
  uint32_t gw = gwIpNet_;

  constexpr size_t CAP = sizeof(clients_) / sizeof(clients_[0]);
  for (size_t i = 0; i < CAP; ++i) {
    if (!clients_[i].used) continue;
    bool macMatch = (memcmp(clients_[i].mac, srcMac, 6) == 0);
    bool ipMatch  = (srcIpNet != 0 && clients_[i].ipNetOrder == srcIpNet);

    if (macMatch && clients_[i].blacklisted) {
      isBlacklisted = true;
      break;
    }
    if (ipMatch && !macMatch) {
      // Another MAC is claiming an active client's IP -> drop (anti-spoofing)
      ipSpoofed = true;
      break;
    }
    if (macMatch && ipMatch && !clients_[i].blacklisted) {
      bool notExpired = (clients_[i].expiresEpoch == 0) ||
                        (nowEpoch < 1700000000LL) ||
                        (nowEpoch < clients_[i].expiresEpoch);
      if (notExpired) {
        isAuthed = true;
      }
      break;
    }
  }

  if (isBlacklisted || ipSpoofed) {
    allow = false;
  } else if (isAuthed) {
    allow = true;
  } else {
    // Unauthenticated client policy:
    //  1) Traffic to local AP gateway (HTTP :80 portal, DNS :53, ICMP ping) -> allow
    //  2) External DNS (port 53 to non-gateway) or DoT (TCP 853) -> drop
    //  3) Resolved walled-garden IPv4 destination -> allow
    //  4) Everything else (raw public IP bypass attempts) -> drop
    if (gw != 0 && dstIpNet == gw) {
      allow = true;
    } else if (dstPort == 53 && (ipProto == 17 || ipProto == 6)) {
      allow = false;
    } else if (dstPort == 853 && ipProto == 6) {
      allow = false;
    } else if (isWalledIpLocked(dstIpNet, nowMs)) {
      allow = true;
    } else {
      allow = false;
    }
  }
  portEXIT_CRITICAL(&mux_);

  if (allow) allowedPackets_++;
  else droppedPackets_++;
  return allow;
}
