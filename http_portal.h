#pragma once

#include <Arduino.h>
#include <WebServer.h>
#include "config_schema.h"
#include "storage_fs.h"
#include "security_auth.h"
#include "session_mgr.h"
#include "wifi_napt.h"
#include "dhcp_dns.h"
#include "firebase_client.h"
#include "telegram_client.h"
#include "health_monitor.h"

class HttpPortalServer {
 public:
  bool begin(StorageManager& storage,
             SecurityAuth& auth,
             SessionManager& sessions,
             WifiNaptManager& wifi,
             DhcpDnsServer& dns,
             FirebaseClient& firebase,
             TelegramClient& telegram,
             HealthMonitor& health,
             AppConfig& cfg,
             SecretConfig& secrets);
  void tick(); // Calls WebServer::handleClient()

 private:
  WebServer server_{HTTP_PORT};
  StorageManager* storage_   = nullptr;
  SecurityAuth* auth_        = nullptr;
  SessionManager* sessions_  = nullptr;
  WifiNaptManager* wifi_     = nullptr;
  DhcpDnsServer* dns_        = nullptr;
  FirebaseClient* firebase_  = nullptr;
  TelegramClient* telegram_  = nullptr;
  HealthMonitor* health_     = nullptr;
  AppConfig* cfg_            = nullptr;
  SecretConfig* secrets_     = nullptr;

  void registerRoutes();
  bool serveGzipFile(const char* gzPath, const char* fallbackPath, const char* contentType);
  void sendJson(int code, const JsonDocument& doc);
  void sendError(int code, const String& msg);
  bool requireAdmin(AdminSessionEntry& outSess, bool requireCsrf);
  bool callerClientIdentity(uint32_t& outIpNet, String& outIpStr, String& outMac);
  bool isLicenseBlockedForAction() const;
  String portalRedirectUrl() const;

  // UI & OS probes
  void handleIndex();
  void handleAdminUi();
  void handleCapport();
  void handleOsProbe(bool appleStyle);
  void handleNotFound();

  // Public portal APIs
  void handlePortalInit();
  void handleSessionStatus();
  void handleVoucherRedeem();
  void handleTrialStart();
  void handleOrderSubmit();

  // Admin auth APIs
  void handleAuthStatus();
  void handleSetup();
  void handleLogin();
  void handleLogout();

  // Admin management APIs
  void handleStats();
  void handleClients();
  void handleClientKick();
  void handleSettingsGet();
  void handleSettingsSave();
  void handleFirebaseSave();
  void handleFirebaseTest();
  void handleTelegramSave();
  void handleTelegramTest();
  void handleWifiScan();
  void handleWifiConnect();
  void handlePlansGet();
  void handlePlansSave();
  void handlePlansDelete();
  void handleVouchersGet();
  void handleVouchersCreate();
  void handleVouchersAction();
  void handleOrdersGet();
  void handleOrdersAction();
  void handleWhitelistGet();
  void handleWhitelistSave();
  void handleWhitelistDelete();
  void handleBlacklistGet();
  void handleBlacklistSave();
  void handleBlacklistDelete();
  void handleLicenseStatus();
  void handleReboot();
  void handleFactoryReset();
};
