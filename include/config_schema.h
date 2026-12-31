#pragma once

#include <Arduino.h>
#include <vector>

struct AppConfig {
  // Branding (editable from /admin)
  String portalTitle      = "SANTO HOTSPOT";
  String heroBadge        = "Fast & Reliable Wi-Fi";
  String heroTitle        = "Welcome to SANTO HOTSPOT";
  String noticeText       = "Enter a voucher code or request a package below.";
  String devCreditText    = "Developed By : SANTO";
  String devCreditUrl     = "";

  // Support & manual MFS numbers (Bangladesh bKash / Nagad / Rocket)
  String supportPhone     = "";
  String bkashNumber      = "";
  String nagadNumber      = "";
  String rocketNumber     = "";

  // Wi-Fi SoftAP & STA uplink
  String apSsid           = "SANTO HOTSPOT";
  String apPass           = "";         // Empty = open hotspot AP
  uint8_t apMaxConn       = 10;         // Conservative for single 2.4 GHz radio
  String staSsid          = "";
  String staPass          = "";

  // Free trial options
  bool     freeTrialEnabled    = false;
  uint32_t freeTrialDurationS  = 600;   // 10 minutes
  uint32_t freeTrialCooldownS  = 86400; // 24 hours per MAC

  // Walled garden (comma-separated wildcards allowed before login)
  String allowedDomains = "*.firebaseio.com,*.firebasedatabase.app,*.firebaseapp.com,*.bka.sh";

  // Owner-owned Firebase client configuration (NO service account keys)
  bool   fbEnabled        = false;
  String fbProjectId      = "";
  String fbApiKey         = "";         // Public Web API key; secured by RTDB rules
  String fbDbUrl          = "";         // e.g. https://<project-id>-default-rtdb.firebaseio.com
  String fbAuthEmail      = "";         // Dedicated per-device Firebase Auth email
  uint32_t fbSyncIntervalS = 180;       // Periodic license/telemetry sync interval
  uint32_t licenseGraceSec = 604800;    // 7 days offline grace window
  bool   enforceLicenseLock = false;    // When true, blocks voucher generation if suspended/expired

  // Owner-owned Telegram Bot notifications (no third-party relay)
  bool   tgEnabled        = false;
  String tgChatId         = "";
  bool   tgNotifyOrders   = true;
  bool   tgNotifyDevices  = true;
  bool   tgNotifyHealth   = true;

  // Timezone offset in seconds (Bangladesh Standard Time UTC+6 = 21600)
  int32_t gmtOffsetSec    = 21600;
};

// Secrets stored ONLY in NVS namespace "santo_sec", never returned by GET APIs or logged
struct SecretConfig {
  String adminSaltHex;
  String adminPassHashHex;
  String fbAuthPass;
  String fbRefreshToken;
  String tgBotToken;
  int64_t lastLicenseOkEpoch = 0;
};

struct Plan {
  String   id;
  String   name;
  uint32_t durationSec = 3600;
  uint32_t priceBdt    = 0;
  String   badge;
  bool     enabled     = true;
};

struct Voucher {
  String  code;          // Uppercase alphanumeric code
  String  planId;
  uint32_t durationSec = 3600;
  uint32_t priceBdt    = 0;
  String  status;        // "unused" | "active" | "expired" | "revoked"
  String  boundMac;      // Normalized AA:BB:CC:DD:EE:FF
  String  note;
  int64_t createdEpoch   = 0;
  int64_t activatedEpoch = 0;
  int64_t expiresEpoch   = 0;
  bool    syncedCloud    = false;
};

struct PaymentOrder {
  String   id;
  String   planId;
  String   planName;
  uint32_t amountBdt   = 0;
  String   method;       // "bKash" | "Nagad" | "Rocket" | "Cash"
  String   senderPhone;
  String   trxId;
  String   clientMac;
  String   clientIp;
  String   status;       // "pending" | "approved" | "rejected"
  String   issuedVoucher;
  int64_t  createdEpoch  = 0;
  int64_t  updatedEpoch  = 0;
  bool     syncedCloud   = false;
};

struct TrialRecord {
  String  mac;
  int64_t lastUsedEpoch = 0;
  uint32_t usesCount    = 0;
};

struct ListEntry {
  String  mac;
  String  label;         // Label (whitelist) or reason (blacklist)
  int64_t addedEpoch = 0;
};

struct ActiveSession {
  String   mac;
  uint32_t ipAddr       = 0;      // Network byte order (esp_ip4_addr_t.addr / IPAddress)
  String   ipStr;
  String   source;                // "voucher" | "trial" | "whitelist"
  String   refCode;               // Voucher code or "TRIAL" / "WHITELIST"
  String   planName;
  int64_t  startedEpoch = 0;
  int64_t  expiresEpoch = 0;      // 0 = unlimited (whitelist)
  uint32_t lastSeenMs   = 0;
};

struct LicenseState {
  bool    configured     = false;
  bool    approved       = true;  // Local mode stays usable unless enforceLicenseLock is true
  bool    expired        = false;
  bool    offlineGrace   = false;
  String  status         = "local";  // "local" | "active" | "suspended" | "expired" | "grace" | "error"
  String  planTier       = "local";
  int64_t validUntil     = 0;
  int64_t lastSyncEpoch  = 0;
  String  lastError;
};

struct HealthStats {
  uint32_t uptimeSec         = 0;
  uint32_t freeHeap          = 0;
  uint32_t minFreeHeap       = 0;
  uint32_t largestHeapBlock  = 0;
  uint32_t freePsram         = 0;
  uint32_t totalPsram        = 0;
  uint32_t flashSizeBytes    = 0;
  uint32_t fsTotalBytes      = 0;
  uint32_t fsUsedBytes       = 0;
  uint32_t maxLoopLatencyMs  = 0;
  uint8_t  apClients         = 0;
  bool     wanUp             = false;
  bool     ntpSynced         = false;
  bool     naptActive        = false;
  int32_t  staRssi           = 0;
  bool     criticalAlert     = false;
};

// Shared MAC/IP utility helpers (implemented in storage_fs.cpp)
String normalizeMac(const String& raw);
bool isValidMac(const String& mac);
String macBytesToStr(const uint8_t mac[6]);
bool parseMacStr(const String& macStr, uint8_t out[6]);
String formatIpU32(uint32_t ipNetOrder);
String escapeJsonHtmlSafe(const String& in);
bool isTimeSynced();
int64_t currentEpoch();
