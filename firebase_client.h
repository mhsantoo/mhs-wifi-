#pragma once

#include <Arduino.h>
#include "config_schema.h"
#include "storage_fs.h"
#include "session_mgr.h"
#include "wifi_napt.h"

/**
 * Owner-configured Firebase Authentication & Realtime Database client.
 *
 * Security design:
 *  - Uses short-lived Firebase ID token (~1h TTL) kept strictly in RAM.
 *  - Persists only the revocable refreshToken in NVS ("santo_sec").
 *  - Enforces TLS Root CA pinning (fails closed if CA PEM missing & TLS_ALLOW_INSECURE_DEV=0).
 *  - Never stores or transmits Service Account private keys.
 */
class FirebaseClient {
 public:
  bool begin(StorageManager& storage, SessionManager& sessions,
             WifiNaptManager& wifi, const String& deviceId);
  void updateConfig(const AppConfig& cfg, const SecretConfig& sec);

  // Called from Core 1 background worker task (non-blocking w.r.t HTTP portal)
  void tick();

  // Triggered explicitly by /api/firebase_test (runs on HTTP handler or worker)
  bool testConnection(String& outMessage);

  LicenseState getLicenseState() const;
  bool isTokenActive() const;
  int64_t lastSyncEpoch() const;
  String lastError() const;

 private:
  StorageManager* storage_ = nullptr;
  SessionManager* sessions_ = nullptr;
  WifiNaptManager* wifi_ = nullptr;
  mutable SemaphoreHandle_t mtx_ = nullptr;

  String deviceId_;
  AppConfig cfg_;
  SecretConfig sec_;
  LicenseState license_;

  String idToken_;               // RAM only — never saved to flash or logged
  uint32_t tokenRefreshAtMs_ = 0;
  uint32_t nextSyncAtMs_     = 0;
  uint32_t backoffMs_        = 15000UL;
  uint32_t maxBackoffMs_     = 900000UL; // 15 min cap

  bool ensureAuthenticated(String& outError);
  bool signInWithPassword(String& outError);
  bool refreshIdToken(String& outError);

  bool syncLicenseNode(String& outError);
  bool pushMetaAndTelemetry(String& outError);
  bool pushPendingOrders(String& outError);
  bool pushPendingVouchers(String& outError);

  void evaluateOfflineGrace();
  bool httpsRequest(const String& method, const String& url, const String& jsonBody,
                    int& outHttpCode, String& outResp, String& outError);
  bool isConfiguredLocked() const;
  bool isValidRtdbUrl(const String& url) const;
};
