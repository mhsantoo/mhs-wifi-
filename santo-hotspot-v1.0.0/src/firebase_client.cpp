#include "firebase_client.h"
#include "app_version.h"
#include "secrets_ca.h"

#include <ArduinoJson.h>
#include <HTTPClient.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <string.h>

namespace {
class FbGuard {
 public:
  explicit FbGuard(SemaphoreHandle_t m) : m_(m) { if (m_) xSemaphoreTake(m_, portMAX_DELAY); }
  ~FbGuard() { if (m_) xSemaphoreGive(m_); }
 private:
  SemaphoreHandle_t m_;
};
} // namespace

bool FirebaseClient::begin(StorageManager& storage, SessionManager& sessions,
                           WifiNaptManager& wifi, const String& deviceId) {
  storage_  = &storage;
  sessions_ = &sessions;
  wifi_     = &wifi;
  deviceId_ = deviceId;
  if (!mtx_) mtx_ = xSemaphoreCreateMutex();
  nextSyncAtMs_ = millis() + 8000UL;
  return true;
}

void FirebaseClient::updateConfig(const AppConfig& cfg, const SecretConfig& sec) {
  FbGuard g(mtx_);
  bool authChanged = (cfg_.fbApiKey != cfg.fbApiKey) ||
                     (cfg_.fbAuthEmail != cfg.fbAuthEmail) ||
                     (sec_.fbAuthPass != sec.fbAuthPass) ||
                     (cfg_.fbDbUrl != cfg.fbDbUrl);
  cfg_ = cfg;
  sec_ = sec;
  license_.configured = isConfiguredLocked();
  if (authChanged) {
    idToken_ = "";
    tokenRefreshAtMs_ = 0;
    backoffMs_ = 15000UL;
    nextSyncAtMs_ = millis() + 2000UL;
  }
  if (!license_.configured) {
    license_.approved = true;
    license_.expired = false;
    license_.offlineGrace = false;
    license_.status = "local";
    license_.planTier = "local";
    license_.lastError = "";
  }
}

bool FirebaseClient::isConfiguredLocked() const {
  return cfg_.fbEnabled &&
         !cfg_.fbApiKey.isEmpty() &&
         !cfg_.fbDbUrl.isEmpty() &&
         isValidRtdbUrl(cfg_.fbDbUrl) &&
         !cfg_.fbAuthEmail.isEmpty() &&
         (!sec_.fbAuthPass.isEmpty() || !sec_.fbRefreshToken.isEmpty());
}

bool FirebaseClient::isValidRtdbUrl(const String& url) const {
  if (!url.startsWith("https://")) return false;
  return url.indexOf(".firebaseio.com") > 8 || url.indexOf(".firebasedatabase.app") > 8;
}

LicenseState FirebaseClient::getLicenseState() const {
  FbGuard g(mtx_);
  return license_;
}

bool FirebaseClient::isTokenActive() const {
  FbGuard g(mtx_);
  return !idToken_.isEmpty() && static_cast<int32_t>(tokenRefreshAtMs_ - millis()) > 0;
}

int64_t FirebaseClient::lastSyncEpoch() const {
  FbGuard g(mtx_);
  return license_.lastSyncEpoch;
}

String FirebaseClient::lastError() const {
  FbGuard g(mtx_);
  return license_.lastError;
}

void FirebaseClient::evaluateOfflineGrace() {
  if (!license_.configured) return;
  int64_t now = currentEpoch();
  if (sec_.lastLicenseOkEpoch > 1700000000LL && now > 1700000000LL) {
    int64_t age = now - sec_.lastLicenseOkEpoch;
    if (age <= static_cast<int64_t>(cfg_.licenseGraceSec)) {
      license_.approved = true;
      license_.offlineGrace = true;
      license_.status = "grace";
      return;
    }
  }
  if (!cfg_.enforceLicenseLock) {
    license_.approved = true;
    license_.offlineGrace = true;
    license_.status = "grace";
  } else {
    license_.approved = false;
    license_.offlineGrace = false;
    license_.status = "error";
  }
}

bool FirebaseClient::httpsRequest(const String& method, const String& url,
                                  const String& jsonBody, int& outHttpCode,
                                  String& outResp, String& outError) {
  outHttpCode = 0;
  outResp = "";

  if (WiFi.status() != WL_CONNECTED) {
    outError = "WAN offline";
    return false;
  }

  WiFiClientSecure tls;
  if (strlen(GOOGLE_ROOT_CA_PEM) > 0) {
    tls.setCACert(GOOGLE_ROOT_CA_PEM);
  } else {
#if TLS_ALLOW_INSECURE_DEV
    Serial.println("[FB] WARNING: TLS_ALLOW_INSECURE_DEV=1 — skipping cert verification.");
    tls.setInsecure();
#else
    outError = "Missing GOOGLE_ROOT_CA_PEM in include/secrets_ca.h (run scripts/fetch_ca_bundle.py).";
    return false;
#endif
  }

  HTTPClient http;
  http.setTimeout(10000);
  if (!http.begin(tls, url)) {
    outError = "HTTPClient begin() failed";
    return false;
  }
  if (!jsonBody.isEmpty()) {
    http.addHeader("Content-Type", "application/json");
  }

  if (method == "GET")        outHttpCode = http.GET();
  else if (method == "POST")  outHttpCode = http.POST(jsonBody);
  else if (method == "PUT")   outHttpCode = http.PUT(jsonBody);
  else if (method == "PATCH") outHttpCode = http.PATCH(jsonBody);
  else {
    http.end();
    outError = "Unsupported HTTP method";
    return false;
  }

  outResp = http.getString();
  http.end();

  if (outHttpCode >= 200 && outHttpCode < 300) {
    outError = "";
    return true;
  }
  outError = String("HTTP ") + outHttpCode;
  return false;
}

bool FirebaseClient::signInWithPassword(String& outError) {
  if (cfg_.fbApiKey.isEmpty() || cfg_.fbAuthEmail.isEmpty() || sec_.fbAuthPass.isEmpty()) {
    outError = "Firebase email/password or Web API key missing.";
    return false;
  }

  String url = String("https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=") + cfg_.fbApiKey;
  JsonDocument req;
  req["email"] = cfg_.fbAuthEmail;
  req["password"] = sec_.fbAuthPass;
  req["returnSecureToken"] = true;

  String body, resp;
  serializeJson(req, body);
  int code = 0;
  if (!httpsRequest("POST", url, body, code, resp, outError)) {
    return false;
  }

  JsonDocument doc;
  if (deserializeJson(doc, resp)) {
    outError = "Invalid Auth JSON response.";
    return false;
  }
  const char* idTok  = doc["idToken"];
  const char* refTok = doc["refreshToken"];
  const char* expStr = doc["expiresIn"];
  if (!idTok || !refTok) {
    outError = "Auth response missing tokens.";
    return false;
  }

  idToken_ = idTok;
  sec_.fbRefreshToken = refTok;
  if (storage_) storage_->saveSecrets(sec_);

  uint32_t ttlSec = expStr ? static_cast<uint32_t>(strtoul(expStr, nullptr, 10)) : 3600U;
  uint32_t lead = (ttlSec > 300U) ? (ttlSec - 300U) : (ttlSec / 2U);
  tokenRefreshAtMs_ = millis() + lead * 1000UL;
  Serial.printf("[FB] Signed in; ID token TTL=%us (kept in RAM only).\n", ttlSec);
  return true;
}

bool FirebaseClient::refreshIdToken(String& outError) {
  if (cfg_.fbApiKey.isEmpty() || sec_.fbRefreshToken.isEmpty()) {
    outError = "No refresh token available.";
    return false;
  }

  String url = String("https://securetoken.googleapis.com/v1/token?key=") + cfg_.fbApiKey;
  JsonDocument req;
  req["grant_type"] = "refresh_token";
  req["refresh_token"] = sec_.fbRefreshToken;

  String body, resp;
  serializeJson(req, body);
  int code = 0;
  if (!httpsRequest("POST", url, body, code, resp, outError)) {
    return false;
  }

  JsonDocument doc;
  if (deserializeJson(doc, resp)) {
    outError = "Invalid token refresh JSON.";
    return false;
  }
  const char* newId  = doc["id_token"];
  const char* newRef = doc["refresh_token"];
  const char* expStr = doc["expires_in"];
  if (!newId) {
    outError = "Token refresh missing id_token.";
    return false;
  }

  idToken_ = newId;
  if (newRef && strlen(newRef) > 0 && sec_.fbRefreshToken != newRef) {
    sec_.fbRefreshToken = newRef;
    if (storage_) storage_->saveSecrets(sec_);
  }

  uint32_t ttlSec = expStr ? static_cast<uint32_t>(strtoul(expStr, nullptr, 10)) : 3600U;
  uint32_t lead = (ttlSec > 300U) ? (ttlSec - 300U) : (ttlSec / 2U);
  tokenRefreshAtMs_ = millis() + lead * 1000UL;
  Serial.printf("[FB] Refreshed ID token; TTL=%us.\n", ttlSec);
  return true;
}

bool FirebaseClient::ensureAuthenticated(String& outError) {
  uint32_t now = millis();
  if (!idToken_.isEmpty() && static_cast<int32_t>(tokenRefreshAtMs_ - now) > 0) {
    return true;
  }
  if (!sec_.fbRefreshToken.isEmpty() && refreshIdToken(outError)) {
    return true;
  }
  if (!sec_.fbAuthPass.isEmpty() && signInWithPassword(outError)) {
    return true;
  }
  return false;
}

bool FirebaseClient::syncLicenseNode(String& outError) {
  String base = cfg_.fbDbUrl;
  while (base.endsWith("/")) base.remove(base.length() - 1);
  String url = base + "/devices/" + deviceId_ + "/license.json?auth=" + idToken_;

  int code = 0;
  String resp;
  if (!httpsRequest("GET", url, "", code, resp, outError)) {
    if (code == 401) idToken_ = ""; // Force re-auth on next cycle
    return false;
  }

  int64_t now = currentEpoch();
  license_.lastSyncEpoch = now;

  if (resp == "null" || resp.isEmpty()) {
    license_.planTier = "unprovisioned";
    license_.validUntil = 0;
    license_.expired = false;
    license_.offlineGrace = false;
    license_.approved = !cfg_.enforceLicenseLock;
    license_.status = license_.approved ? "local" : "suspended";
    license_.lastError = "";
    return true;
  }

  JsonDocument doc;
  if (deserializeJson(doc, resp)) {
    outError = "Invalid license JSON.";
    return false;
  }

  String st = doc["status"] | "active";
  license_.validUntil = doc["validUntilEpoch"] | 0LL;
  license_.planTier   = doc["planTier"] | "standard";
  license_.expired    = (license_.validUntil > 0 && now > 1700000000LL && now > license_.validUntil);
  license_.approved   = (st == "active") && !license_.expired;
  license_.offlineGrace = false;
  license_.status     = license_.expired ? "expired" : st;
  license_.lastError  = "";

  if (license_.approved && now > 1700000000LL) {
    sec_.lastLicenseOkEpoch = now;
    if (storage_) storage_->saveSecrets(sec_);
  }
  return true;
}

bool FirebaseClient::pushMetaAndTelemetry(String& outError) {
  String base = cfg_.fbDbUrl;
  while (base.endsWith("/")) base.remove(base.length() - 1);

  JsonDocument meta;
  meta["brand"]         = FW_BRAND;
  meta["fwVersion"]     = FW_VERSION;
  meta["chip"]          = "ESP32-S3";
  meta["lastSeenEpoch"] = currentEpoch();
  String metaBody, resp;
  serializeJson(meta, metaBody);
  int code = 0;
  httpsRequest("PATCH", base + "/devices/" + deviceId_ + "/meta.json?auth=" + idToken_,
               metaBody, code, resp, outError);

  JsonDocument tel;
  tel["online"]        = true;
  tel["uptimeSeconds"] = millis() / 1000UL;
  tel["freeHeap"]      = ESP.getFreeHeap();
  tel["freePsram"]     = ESP.getFreePsram();
  tel["apClients"]     = wifi_ ? wifi_->apClientCount() : 0;
  tel["staRssi"]       = wifi_ ? wifi_->staRssi() : 0;
  tel["activeVouchers"]= sessions_ ? sessions_->countActiveVouchers() : 0;
  tel["unusedVouchers"]= sessions_ ? sessions_->countUnusedVouchers() : 0;
  tel["pendingOrders"] = sessions_ ? sessions_->countPendingOrders() : 0;
  tel["revenueBdt"]    = sessions_ ? sessions_->totalApprovedRevenueBdt() : 0;
  tel["updatedEpoch"]  = currentEpoch();

  String telBody;
  serializeJson(tel, telBody);
  return httpsRequest("PUT", base + "/devices/" + deviceId_ + "/telemetry.json?auth=" + idToken_,
                      telBody, code, resp, outError);
}

bool FirebaseClient::pushPendingOrders(String& outError) {
  if (!sessions_) return true;
  String base = cfg_.fbDbUrl;
  while (base.endsWith("/")) base.remove(base.length() - 1);

  auto orders = sessions_->getOrders();
  int pushed = 0;
  for (const auto& o : orders) {
    if (o.syncedCloud || pushed >= 5) continue;
    JsonDocument doc;
    doc["planId"]        = o.planId;
    doc["planName"]      = o.planName;
    doc["amountBdt"]     = o.amountBdt;
    doc["method"]        = o.method;
    doc["senderPhone"]   = o.senderPhone;
    doc["trxId"]         = o.trxId;
    doc["clientMac"]     = o.clientMac;
    doc["status"]        = o.status;
    doc["issuedVoucher"] = o.issuedVoucher;
    doc["createdEpoch"]  = o.createdEpoch;
    doc["updatedEpoch"]  = o.updatedEpoch;

    String body, resp;
    serializeJson(doc, body);
    int code = 0;
    String url = base + "/devices/" + deviceId_ + "/orders/" + o.id + ".json?auth=" + idToken_;
    if (httpsRequest("PUT", url, body, code, resp, outError)) {
      sessions_->markOrderSynced(o.id);
      pushed++;
    } else {
      return false;
    }
  }
  return true;
}

bool FirebaseClient::pushPendingVouchers(String& outError) {
  if (!sessions_) return true;
  String base = cfg_.fbDbUrl;
  while (base.endsWith("/")) base.remove(base.length() - 1);

  auto vouchers = sessions_->getVouchers();
  int pushed = 0;
  for (const auto& v : vouchers) {
    if (v.syncedCloud || pushed >= 5) continue;
    JsonDocument doc;
    doc["planId"]         = v.planId;
    doc["durationSec"]    = v.durationSec;
    doc["priceBdt"]       = v.priceBdt;
    doc["status"]         = v.status;
    doc["boundMac"]       = v.boundMac;
    doc["createdEpoch"]   = v.createdEpoch;
    doc["activatedEpoch"] = v.activatedEpoch;
    doc["expiresEpoch"]   = v.expiresEpoch;

    String body, resp;
    serializeJson(doc, body);
    int code = 0;
    String url = base + "/devices/" + deviceId_ + "/vouchers/" + v.code + ".json?auth=" + idToken_;
    if (httpsRequest("PUT", url, body, code, resp, outError)) {
      sessions_->markVoucherSynced(v.code);
      pushed++;
    } else {
      return false;
    }
  }
  return true;
}

bool FirebaseClient::testConnection(String& outMessage) {
  FbGuard g(mtx_);
  if (!isConfiguredLocked()) {
    outMessage = "Firebase is disabled or missing required fields (API Key, RTDB URL, Email, Password).";
    return false;
  }
  if (!wifi_ || !wifi_->isWanUp() || !isTimeSynced()) {
    outMessage = "WAN uplink and NTP time sync are required before TLS Firebase connection.";
    return false;
  }
  String err;
  if (!ensureAuthenticated(err)) {
    license_.lastError = err;
    outMessage = String("Auth failed: ") + err;
    return false;
  }
  if (!syncLicenseNode(err)) {
    license_.lastError = err;
    outMessage = String("RTDB license read failed: ") + err;
    return false;
  }
  pushMetaAndTelemetry(err);
  outMessage = String("Connected OK. License status: ") + license_.status;
  return true;
}

void FirebaseClient::tick() {
  uint32_t now = millis();
  if (static_cast<int32_t>(now - nextSyncAtMs_) < 0) return;

  FbGuard g(mtx_);
  if (!isConfiguredLocked()) {
    nextSyncAtMs_ = now + 30000UL;
    return;
  }
  if (!wifi_ || !wifi_->isWanUp() || !isTimeSynced()) {
    evaluateOfflineGrace();
    nextSyncAtMs_ = now + 15000UL;
    return;
  }

  String err;
  bool ok = ensureAuthenticated(err) && syncLicenseNode(err);
  if (ok) {
    pushMetaAndTelemetry(err);
    pushPendingOrders(err);
    pushPendingVouchers(err);
    backoffMs_ = 15000UL;
    uint32_t interval = cfg_.fbSyncIntervalS < 60 ? 60 : cfg_.fbSyncIntervalS;
    nextSyncAtMs_ = now + interval * 1000UL;
  } else {
    license_.lastError = err;
    evaluateOfflineGrace();
    nextSyncAtMs_ = now + backoffMs_;
    backoffMs_ = (backoffMs_ < maxBackoffMs_) ? (backoffMs_ * 2UL) : maxBackoffMs_;
    Serial.printf("[FB] Sync error: %s (retry in %lus)\n", err.c_str(), (nextSyncAtMs_ - now) / 1000UL);
  }
}
