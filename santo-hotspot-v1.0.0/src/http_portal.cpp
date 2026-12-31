#include "http_portal.h"
#include "app_version.h"
#include "captive_firewall.h"

#include <ArduinoJson.h>
#include <LittleFS.h>

namespace {
static const char* COLLECTED_HEADERS[] = { "Cookie", "X-CSRF-Token" };
}

bool HttpPortalServer::begin(StorageManager& storage,
                             SecurityAuth& auth,
                             SessionManager& sessions,
                             WifiNaptManager& wifi,
                             DhcpDnsServer& dns,
                             FirebaseClient& firebase,
                             TelegramClient& telegram,
                             HealthMonitor& health,
                             AppConfig& cfg,
                             SecretConfig& secrets) {
  storage_  = &storage;
  auth_     = &auth;
  sessions_ = &sessions;
  wifi_     = &wifi;
  dns_      = &dns;
  firebase_ = &firebase;
  telegram_ = &telegram;
  health_   = &health;
  cfg_      = &cfg;
  secrets_  = &secrets;

  server_.collectHeaders(COLLECTED_HEADERS, 2);
  registerRoutes();
  server_.begin();
  Serial.printf("[HTTP] SANTO HOTSPOT portal server listening on port %u.\n", HTTP_PORT);
  return true;
}

void HttpPortalServer::tick() {
  server_.handleClient();
}

String HttpPortalServer::portalRedirectUrl() const {
  return String("http://") + wifi_->apIpStr() + "/index.html";
}

bool HttpPortalServer::serveGzipFile(const char* gzPath, const char* fallbackPath,
                                     const char* contentType) {
  if (LittleFS.exists(gzPath)) {
    File f = LittleFS.open(gzPath, "r");
    if (f) {
      server_.sendHeader("Content-Encoding", "gzip");
      server_.sendHeader("Cache-Control", "no-cache");
      server_.streamFile(f, contentType);
      f.close();
      return true;
    }
  }
  if (fallbackPath && LittleFS.exists(fallbackPath)) {
    File f = LittleFS.open(fallbackPath, "r");
    if (f) {
      server_.sendHeader("Cache-Control", "no-cache");
      server_.streamFile(f, contentType);
      f.close();
      return true;
    }
  }
  return false;
}

void HttpPortalServer::sendJson(int code, const JsonDocument& doc) {
  String out;
  serializeJson(doc, out);
  server_.sendHeader("Cache-Control", "no-store");
  server_.sendHeader("X-Content-Type-Options", "nosniff");
  server_.send(code, "application/json", out);
}

void HttpPortalServer::sendError(int code, const String& msg) {
  JsonDocument doc;
  doc["ok"] = false;
  doc["error"] = msg;
  sendJson(code, doc);
}

bool HttpPortalServer::requireAdmin(AdminSessionEntry& outSess, bool requireCsrf) {
  String cookie = server_.header("Cookie");
  if (!auth_->validateSession(cookie, outSess)) {
    sendError(401, "Authentication required.");
    return false;
  }
  if (requireCsrf) {
    String csrf = server_.header("X-CSRF-Token");
    if (!auth_->validateCsrf(outSess, csrf)) {
      sendError(403, "Invalid CSRF token.");
      return false;
    }
  }
  return true;
}

bool HttpPortalServer::callerClientIdentity(uint32_t& outIpNet, String& outIpStr, String& outMac) {
  IPAddress ip = server_.client().remoteIP();
  outIpNet = static_cast<uint32_t>(ip);
  outIpStr = ip.toString();
  sessions_->lookupMacByIp(outIpNet, outMac);
  return !outMac.isEmpty();
}

bool HttpPortalServer::isLicenseBlockedForAction() const {
  if (!cfg_->enforceLicenseLock || !cfg_->fbEnabled) return false;
  LicenseState lic = firebase_->getLicenseState();
  return !lic.approved;
}

void HttpPortalServer::registerRoutes() {
  // Web UI shells
  server_.on("/", HTTP_GET, [this]() { handleIndex(); });
  server_.on("/index.html", HTTP_GET, [this]() { handleIndex(); });
  server_.on("/admin", HTTP_GET, [this]() { handleAdminUi(); });
  server_.on("/admin/", HTTP_GET, [this]() { handleAdminUi(); });
  server_.on("/admin.html", HTTP_GET, [this]() { handleAdminUi(); });

  // RFC 8908 Captive Portal API
  server_.on("/capport", HTTP_GET, [this]() { handleCapport(); });
  server_.on("/.well-known/captive-portal", HTTP_GET, [this]() { handleCapport(); });

  // Legacy OS Captive Portal probes
  server_.on("/generate_24", HTTP_GET, [this]() { handleOsProbe(false); });
  server_.on("/generate_204", HTTP_GET, [this]() { handleOsProbe(false); });
  server_.on("/gen_204", HTTP_GET, [this]() { handleOsProbe(false); });
  server_.on("/hotspot-detect.html", HTTP_GET, [this]() { handleOsProbe(true); });
  server_.on("/library/test/success.html", HTTP_GET, [this]() { handleOsProbe(true); });
  server_.on("/connecttest.txt", HTTP_GET, [this]() { handleOsProbe(false); });
  server_.on("/ncsi.txt", HTTP_GET, [this]() { handleOsProbe(false); });
  server_.on("/success.txt", HTTP_GET, [this]() { handleOsProbe(true); });
  server_.on("/check_network_status.txt", HTTP_GET, [this]() { handleOsProbe(false); });
  server_.on("/canonical.html", HTTP_GET, [this]() { handleOsProbe(true); });
  server_.on("/redirect", HTTP_GET, [this]() { handleOsProbe(false); });
  server_.on("/chat", HTTP_GET, [this]() { handleOsProbe(false); });

  // Public portal APIs
  server_.on("/api/portal_init", HTTP_GET, [this]() { handlePortalInit(); });
  server_.on("/api/session_status", HTTP_GET, [this]() { handleSessionStatus(); });
  server_.on("/api/voucher_redeem", HTTP_POST, [this]() { handleVoucherRedeem(); });
  server_.on("/api/trial_start", HTTP_POST, [this]() { handleTrialStart(); });
  server_.on("/api/order_submit", HTTP_POST, [this]() { handleOrderSubmit(); });

  // Admin authentication APIs
  server_.on("/api/auth_status", HTTP_GET, [this]() { handleAuthStatus(); });
  server_.on("/api/setup", HTTP_POST, [this]() { handleSetup(); });
  server_.on("/api/login", HTTP_POST, [this]() { handleLogin(); });
  server_.on("/api/logout", HTTP_POST, [this]() { handleLogout(); });

  // Admin management APIs
  server_.on("/api/stats", HTTP_GET, [this]() { handleStats(); });
  server_.on("/api/clients", HTTP_GET, [this]() { handleClients(); });
  server_.on("/api/client_kick", HTTP_POST, [this]() { handleClientKick(); });
  server_.on("/api/settings", HTTP_GET, [this]() { handleSettingsGet(); });
  server_.on("/api/settings", HTTP_POST, [this]() { handleSettingsSave(); });
  server_.on("/api/firebase_save", HTTP_POST, [this]() { handleFirebaseSave(); });
  server_.on("/api/firebase_test", HTTP_POST, [this]() { handleFirebaseTest(); });
  server_.on("/api/telegram_save", HTTP_POST, [this]() { handleTelegramSave(); });
  server_.on("/api/telegram_test", HTTP_POST, [this]() { handleTelegramTest(); });
  server_.on("/api/wifi_scan", HTTP_GET, [this]() { handleWifiScan(); });
  server_.on("/api/wifi_connect", HTTP_POST, [this]() { handleWifiConnect(); });
  server_.on("/api/plans", HTTP_GET, [this]() { handlePlansGet(); });
  server_.on("/api/plans", HTTP_POST, [this]() { handlePlansSave(); });
  server_.on("/api/plans/delete", HTTP_POST, [this]() { handlePlansDelete(); });
  server_.on("/api/vouchers", HTTP_GET, [this]() { handleVouchersGet(); });
  server_.on("/api/vouchers", HTTP_POST, [this]() { handleVouchersCreate(); });
  server_.on("/api/vouchers/action", HTTP_POST, [this]() { handleVouchersAction(); });
  server_.on("/api/orders", HTTP_GET, [this]() { handleOrdersGet(); });
  server_.on("/api/orders_action", HTTP_POST, [this]() { handleOrdersAction(); });
  server_.on("/api/whitelist", HTTP_GET, [this]() { handleWhitelistGet(); });
  server_.on("/api/whitelist", HTTP_POST, [this]() { handleWhitelistSave(); });
  server_.on("/api/whitelist/delete", HTTP_POST, [this]() { handleWhitelistDelete(); });
  server_.on("/api/blacklist", HTTP_GET, [this]() { handleBlacklistGet(); });
  server_.on("/api/blacklist", HTTP_POST, [this]() { handleBlacklistSave(); });
  server_.on("/api/blacklist/delete", HTTP_POST, [this]() { handleBlacklistDelete(); });
  server_.on("/api/license_status", HTTP_GET, [this]() { handleLicenseStatus(); });
  server_.on("/api/reboot", HTTP_POST, [this]() { handleReboot(); });
  server_.on("/api/factory_reset", HTTP_POST, [this]() { handleFactoryReset(); });

  server_.onNotFound([this]() { handleNotFound(); });
}

void HttpPortalServer::handleIndex() {
  if (!serveGzipFile("/www/index.html.gz", "/www/index.html", "text/html; charset=utf-8")) {
    server_.send(200, "text/html; charset=utf-8",
                 "<!doctype html><html><body style='font-family:sans-serif;padding:24px'>"
                 "<h2>SANTO HOTSPOT</h2><p>Web UI files missing from LittleFS. Run pio run -t uploadfs.</p>"
                 "</body></html>");
  }
}

void HttpPortalServer::handleAdminUi() {
  if (!serveGzipFile("/www/admin.html.gz", "/www/admin.html", "text/html; charset=utf-8")) {
    server_.send(200, "text/html; charset=utf-8",
                 "<!doctype html><html><body style='font-family:sans-serif;padding:24px'>"
                 "<h2>SANTO HOTSPOT Admin</h2><p>admin.html.gz missing from LittleFS. Run pio run -t uploadfs.</p>"
                 "</body></html>");
  }
}

void HttpPortalServer::handleCapport() {
  uint32_t ipNet = 0; String ipStr, mac;
  callerClientIdentity(ipNet, ipStr, mac);
  ActiveSession sess;
  bool authed = sessions_->isClientAuthorizedByIp(ipNet, &sess);

  JsonDocument doc;
  doc["captive"] = !authed;
  doc["user-portal-url"] = portalRedirectUrl(); // Note: HTTPS domain recommended for strict RFC 8908
  doc["can-extend-session"] = true;
  if (authed && sess.expiresEpoch > 0) {
    int64_t rem = sess.expiresEpoch - currentEpoch();
    if (rem > 0) doc["seconds-remaining"] = rem;
  }
  String out;
  serializeJson(doc, out);
  server_.sendHeader("Cache-Control", "no-store");
  server_.send(200, "application/captive+json", out);
}

void HttpPortalServer::handleOsProbe(bool appleStyle) {
  uint32_t ipNet = 0; String ipStr, mac;
  callerClientIdentity(ipNet, ipStr, mac);
  if (sessions_->isClientAuthorizedByIp(ipNet)) {
    if (appleStyle) {
      server_.send(200, "text/html", "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>");
    } else {
      server_.send(204, "text/plain", "");
    }
    return;
  }
  String url = portalRedirectUrl();
  server_.sendHeader("Location", url, true);
  server_.sendHeader("Cache-Control", "no-store");
  server_.send(302, "text/html",
               String("<!doctype html><html><head><meta http-equiv='refresh' content='0;url=") +
               url + "'></head><body><a href='" + url + "'>Wi-Fi Login</a></body></html>");
}

void HttpPortalServer::handleNotFound() {
  if (server_.uri().startsWith("/api/")) {
    sendError(404, "API route not found.");
    return;
  }
  String url = portalRedirectUrl();
  server_.sendHeader("Location", url, true);
  server_.send(302, "text/plain", "Redirecting to SANTO HOTSPOT portal...");
}

void HttpPortalServer::handlePortalInit() {
  uint32_t ipNet = 0; String ipStr, mac;
  callerClientIdentity(ipNet, ipStr, mac);

  ActiveSession sess;
  bool authed = sessions_->isClientAuthorizedByIp(ipNet, &sess);
  uint32_t trialCd = 0;
  bool trialAvail = sessions_->canUseFreeTrial(mac, trialCd);

  JsonDocument doc;
  doc["ok"] = true;
  doc["brand"] = cfg_->portalTitle;
  doc["fwVersion"] = FW_VERSION;
  doc["deviceId"] = getSantoDeviceId();
  doc["heroBadge"] = cfg_->heroBadge;
  doc["heroTitle"] = cfg_->heroTitle;
  doc["noticeText"] = cfg_->noticeText;
  doc["devCreditText"] = cfg_->devCreditText;
  doc["devCreditUrl"] = cfg_->devCreditUrl;
  doc["supportPhone"] = cfg_->supportPhone;
  doc["bkashNumber"] = cfg_->bkashNumber;
  doc["nagadNumber"] = cfg_->nagadNumber;
  doc["rocketNumber"] = cfg_->rocketNumber;
  doc["wanUp"] = wifi_->isWanUp();

  JsonObject cli = doc["client"].to<JsonObject>();
  cli["ip"] = ipStr;
  cli["mac"] = mac;
  cli["authorized"] = authed;
  if (authed) {
    cli["source"] = sess.source;
    cli["planName"] = sess.planName;
    cli["refCode"] = sess.refCode;
    cli["expiresEpoch"] = sess.expiresEpoch;
    int64_t rem = (sess.expiresEpoch > 0 && isTimeSynced()) ? (sess.expiresEpoch - currentEpoch()) : 0;
    cli["remainingSec"] = rem > 0 ? rem : 0;
  }

  JsonObject tr = doc["trial"].to<JsonObject>();
  tr["enabled"] = cfg_->freeTrialEnabled;
  tr["available"] = trialAvail;
  tr["durationSec"] = cfg_->freeTrialDurationS;
  tr["cooldownRemSec"] = trialCd;

  JsonArray parr = doc["plans"].to<JsonArray>();
  for (const auto& p : sessions_->getPlans()) {
    if (!p.enabled) continue;
    JsonObject po = parr.add<JsonObject>();
    po["id"] = p.id;
    po["name"] = p.name;
    po["durationSec"] = p.durationSec;
    po["priceBdt"] = p.priceBdt;
    po["badge"] = p.badge;
  }
  sendJson(200, doc);
}

void HttpPortalServer::handleSessionStatus() {
  uint32_t ipNet = 0; String ipStr, mac;
  callerClientIdentity(ipNet, ipStr, mac);
  ActiveSession sess;
  bool authed = sessions_->isClientAuthorizedByIp(ipNet, &sess);

  JsonDocument doc;
  doc["ok"] = true;
  doc["ip"] = ipStr;
  doc["mac"] = mac;
  doc["authorized"] = authed;
  if (authed) {
    doc["source"] = sess.source;
    doc["planName"] = sess.planName;
    doc["refCode"] = sess.refCode;
    doc["expiresEpoch"] = sess.expiresEpoch;
    int64_t rem = (sess.expiresEpoch > 0 && isTimeSynced()) ? (sess.expiresEpoch - currentEpoch()) : 0;
    doc["remainingSec"] = rem > 0 ? rem : 0;
  }
  sendJson(200, doc);
}

void HttpPortalServer::handleVoucherRedeem() {
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) {
    sendError(400, "Invalid JSON body.");
    return;
  }
  String code = req["code"] | "";
  uint32_t ipNet = 0; String ipStr, mac;
  callerClientIdentity(ipNet, ipStr, mac);

  ActiveSession sess; String err;
  if (!sessions_->redeemVoucher(code, mac, ipNet, sess, err)) {
    sendError(400, err);
    return;
  }
  JsonDocument doc;
  doc["ok"] = true;
  doc["planName"] = sess.planName;
  doc["refCode"] = sess.refCode;
  doc["expiresEpoch"] = sess.expiresEpoch;
  sendJson(200, doc);
}

void HttpPortalServer::handleTrialStart() {
  uint32_t ipNet = 0; String ipStr, mac;
  callerClientIdentity(ipNet, ipStr, mac);

  ActiveSession sess; String err;
  if (!sessions_->startFreeTrial(mac, ipNet, sess, err)) {
    sendError(400, err);
    return;
  }
  JsonDocument doc;
  doc["ok"] = true;
  doc["planName"] = sess.planName;
  doc["expiresEpoch"] = sess.expiresEpoch;
  sendJson(200, doc);
}

void HttpPortalServer::handleOrderSubmit() {
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) {
    sendError(400, "Invalid JSON body.");
    return;
  }
  String planId = req["planId"] | "";
  String method = req["method"] | "";
  String phone  = req["senderPhone"] | "";
  String trxId  = req["trxId"] | "";

  uint32_t ipNet = 0; String ipStr, mac;
  callerClientIdentity(ipNet, ipStr, mac);

  PaymentOrder ord; String err;
  if (!sessions_->submitOrder(planId, method, phone, trxId, mac, ipNet, ord, err)) {
    sendError(400, err);
    return;
  }

  if (cfg_->tgNotifyOrders && telegram_) {
    String msg = String(FW_BRAND) + " — NEW ORDER\n"
               + "Order: " + ord.id + "\n"
               + "Plan: " + ord.planName + " (" + ord.amountBdt + " BDT)\n"
               + "Method: " + ord.method + "\n"
               + "Phone: " + ord.senderPhone + "\n"
               + "TrxID: " + ord.trxId + "\n"
               + "MAC: " + ord.clientMac;
    telegram_->enqueueMessage(msg);
  }

  JsonDocument doc;
  doc["ok"] = true;
  doc["orderId"] = ord.id;
  doc["status"] = ord.status;
  sendJson(200, doc);
}

void HttpPortalServer::handleAuthStatus() {
  AdminSessionEntry sess;
  bool authed = auth_->validateSession(server_.header("Cookie"), sess);
  JsonDocument doc;
  doc["ok"] = true;
  doc["setupRequired"] = auth_->isSetupRequired();
  doc["authenticated"] = authed;
  doc["csrfToken"] = authed ? sess.csrf : "";
  doc["brand"] = cfg_->portalTitle;
  doc["fwVersion"] = FW_VERSION;
  doc["deviceId"] = getSantoDeviceId();
  sendJson(200, doc);
}

void HttpPortalServer::handleSetup() {
  if (!auth_->isSetupRequired()) {
    sendError(403, "Setup already completed.");
    return;
  }
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) {
    sendError(400, "Invalid JSON body.");
    return;
  }
  String pass = req["password"] | "";
  bool wlSelf = req["whitelistSelf"] | false;
  if (!auth_->setAdminPassword(pass, *secrets_)) {
    sendError(400, "Password must be at least 10 characters.");
    return;
  }
  storage_->saveSecrets(*secrets_);

  if (wlSelf) {
    uint32_t ipNet = 0; String ipStr, mac;
    if (callerClientIdentity(ipNet, ipStr, mac)) {
      String err;
      sessions_->upsertWhitelist(mac, "Admin Device", err);
    }
  }

  String cookieTok, csrfTok;
  auth_->createSession(server_.client().remoteIP().toString(), cookieTok, csrfTok);
  server_.sendHeader("Set-Cookie", String("hs_sess=") + cookieTok + "; HttpOnly; SameSite=Lax; Path=/");

  JsonDocument doc;
  doc["ok"] = true;
  doc["csrfToken"] = csrfTok;
  sendJson(200, doc);
}

void HttpPortalServer::handleLogin() {
  String clientIp = server_.client().remoteIP().toString();
  uint32_t retrySec = 0;
  if (auth_->isRateLimited(clientIp, retrySec)) {
    sendError(429, String("Too many attempts. Retry in ") + retrySec + "s.");
    return;
  }
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) {
    sendError(400, "Invalid JSON body.");
    return;
  }
  String pass = req["password"] | "";
  if (!auth_->verifyAdminPassword(pass)) {
    auth_->recordLoginFailure(clientIp);
    sendError(401, "Invalid password.");
    return;
  }
  auth_->clearLoginFailures(clientIp);

  String cookieTok, csrfTok;
  auth_->createSession(clientIp, cookieTok, csrfTok);
  server_.sendHeader("Set-Cookie", String("hs_sess=") + cookieTok + "; HttpOnly; SameSite=Lax; Path=/");

  JsonDocument doc;
  doc["ok"] = true;
  doc["csrfToken"] = csrfTok;
  sendJson(200, doc);
}

void HttpPortalServer::handleLogout() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  auth_->revokeSession(server_.header("Cookie"));
  server_.sendHeader("Set-Cookie", "hs_sess=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
  JsonDocument doc; doc["ok"] = true;
  sendJson(200, doc);
}

void HttpPortalServer::handleStats() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, false)) return;

  HealthStats hs = health_->getStats();
  LicenseState lic = firebase_->getLicenseState();

  JsonDocument doc;
  doc["ok"] = true;
  doc["deviceId"] = getSantoDeviceId();
  doc["brand"] = cfg_->portalTitle;
  doc["fwVersion"] = FW_VERSION;
  doc["uptimeSec"] = hs.uptimeSec;
  doc["freeHeap"] = hs.freeHeap;
  doc["minFreeHeap"] = hs.minFreeHeap;
  doc["largestHeapBlock"] = hs.largestHeapBlock;
  doc["freePsram"] = hs.freePsram;
  doc["totalPsram"] = hs.totalPsram;
  doc["flashSizeBytes"] = hs.flashSizeBytes;
  doc["fsTotalBytes"] = hs.fsTotalBytes;
  doc["fsUsedBytes"] = hs.fsUsedBytes;
  doc["maxLoopLatencyMs"] = hs.maxLoopLatencyMs;
  doc["apClients"] = hs.apClients;
  doc["apIp"] = wifi_->apIpStr();
  doc["staIp"] = wifi_->staIpStr();
  doc["staRssi"] = hs.staRssi;
  doc["wanUp"] = hs.wanUp;
  doc["ntpSynced"] = hs.ntpSynced;
  doc["naptActive"] = hs.naptActive;
  doc["fwInstalled"] = CaptiveFirewall::instance().isInstalled();
  doc["fwDropped"] = CaptiveFirewall::instance().droppedPackets();
  doc["fwAllowed"] = CaptiveFirewall::instance().allowedPackets();
  doc["unusedVouchers"] = sessions_->countUnusedVouchers();
  doc["activeVouchers"] = sessions_->countActiveVouchers();
  doc["pendingOrders"] = sessions_->countPendingOrders();
  doc["revenueBdt"] = sessions_->totalApprovedRevenueBdt();
  doc["fbTokenActive"] = firebase_->isTokenActive();
  doc["fbStatus"] = lic.status;
  doc["tgConfigured"] = telegram_->isConfigured();
  sendJson(200, doc);
}

void HttpPortalServer::handleClients() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, false)) return;

  JsonDocument doc;
  doc["ok"] = true;
  JsonArray arr = doc["clients"].to<JsonArray>();
  auto bindings = sessions_->getClientBindings();
  auto active = sessions_->getActiveSessions();
  int64_t now = currentEpoch();

  for (const auto& b : bindings) {
    JsonObject obj = arr.add<JsonObject>();
    obj["mac"] = b.mac;
    obj["ip"] = formatIpU32(b.ipNetOrder);
    bool isWl = sessions_->isClientWhitelisted(b.mac);
    bool isBl = sessions_->isClientBlacklisted(b.mac);
    obj["status"] = isBl ? "blacklisted" : (isWl ? "whitelisted" : "captive");
    obj["planName"] = isWl ? "Whitelist" : "";
    obj["remainingSec"] = 0;

    if (!isBl && !isWl) {
      for (const auto& s : active) {
        if (s.mac == b.mac) {
          obj["status"] = "authorized";
          obj["source"] = s.source;
          obj["refCode"] = s.refCode;
          obj["planName"] = s.planName;
          int64_t rem = (s.expiresEpoch > 0 && isTimeSynced()) ? (s.expiresEpoch - now) : 0;
          obj["remainingSec"] = rem > 0 ? rem : 0;
          break;
        }
      }
    }
  }
  sendJson(200, doc);
}

void HttpPortalServer::handleClientKick() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }
  String mac = req["mac"] | "";
  bool ok = sessions_->kickClientByMac(mac);
  JsonDocument doc; doc["ok"] = ok;
  sendJson(ok ? 200 : 404, doc);
}

void HttpPortalServer::handleSettingsGet() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, false)) return;

  JsonDocument doc;
  doc["ok"] = true;
  doc["portalTitle"] = cfg_->portalTitle;
  doc["heroBadge"] = cfg_->heroBadge;
  doc["heroTitle"] = cfg_->heroTitle;
  doc["noticeText"] = cfg_->noticeText;
  doc["devCreditText"] = cfg_->devCreditText;
  doc["devCreditUrl"] = cfg_->devCreditUrl;
  doc["supportPhone"] = cfg_->supportPhone;
  doc["bkashNumber"] = cfg_->bkashNumber;
  doc["nagadNumber"] = cfg_->nagadNumber;
  doc["rocketNumber"] = cfg_->rocketNumber;
  doc["apSsid"] = cfg_->apSsid;
  doc["apPass"] = cfg_->apPass;
  doc["apMaxConn"] = cfg_->apMaxConn;
  doc["staSsid"] = cfg_->staSsid;
  doc["freeTrialEnabled"] = cfg_->freeTrialEnabled;
  doc["freeTrialDurationS"] = cfg_->freeTrialDurationS;
  doc["freeTrialCooldownS"] = cfg_->freeTrialCooldownS;
  doc["allowedDomains"] = cfg_->allowedDomains;
  doc["gmtOffsetSec"] = cfg_->gmtOffsetSec;

  // Firebase (non-secret fields + boolean flag only)
  doc["fbEnabled"] = cfg_->fbEnabled;
  doc["fbProjectId"] = cfg_->fbProjectId;
  doc["fbApiKey"] = cfg_->fbApiKey;
  doc["fbDbUrl"] = cfg_->fbDbUrl;
  doc["fbAuthEmail"] = cfg_->fbAuthEmail;
  doc["fbSyncIntervalS"] = cfg_->fbSyncIntervalS;
  doc["licenseGraceSec"] = cfg_->licenseGraceSec;
  doc["enforceLicenseLock"] = cfg_->enforceLicenseLock;
  doc["hasFbPassword"] = !secrets_->fbAuthPass.isEmpty();

  // Telegram (non-secret fields + boolean flag only)
  doc["tgEnabled"] = cfg_->tgEnabled;
  doc["tgChatId"] = cfg_->tgChatId;
  doc["tgNotifyOrders"] = cfg_->tgNotifyOrders;
  doc["tgNotifyDevices"] = cfg_->tgNotifyDevices;
  doc["tgNotifyHealth"] = cfg_->tgNotifyHealth;
  doc["hasTgToken"] = !secrets_->tgBotToken.isEmpty();
  sendJson(200, doc);
}

void HttpPortalServer::handleSettingsSave() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  if (isLicenseBlockedForAction()) {
    sendError(403, "License expired or suspended. Sync or renew license.");
    return;
  }
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }

  String prevApSsid = cfg_->apSsid;
  String prevApPass = cfg_->apPass;
  uint8_t prevMax   = cfg_->apMaxConn;

  if (!req["portalTitle"].isNull())        cfg_->portalTitle = req["portalTitle"].as<String>();
  if (!req["heroBadge"].isNull())          cfg_->heroBadge = req["heroBadge"].as<String>();
  if (!req["heroTitle"].isNull())          cfg_->heroTitle = req["heroTitle"].as<String>();
  if (!req["noticeText"].isNull())         cfg_->noticeText = req["noticeText"].as<String>();
  if (!req["devCreditText"].isNull())      cfg_->devCreditText = req["devCreditText"].as<String>();
  if (!req["devCreditUrl"].isNull())       cfg_->devCreditUrl = req["devCreditUrl"].as<String>();
  if (!req["supportPhone"].isNull())       cfg_->supportPhone = req["supportPhone"].as<String>();
  if (!req["bkashNumber"].isNull())        cfg_->bkashNumber = req["bkashNumber"].as<String>();
  if (!req["nagadNumber"].isNull())        cfg_->nagadNumber = req["nagadNumber"].as<String>();
  if (!req["rocketNumber"].isNull())       cfg_->rocketNumber = req["rocketNumber"].as<String>();
  if (!req["apSsid"].isNull())             cfg_->apSsid = req["apSsid"].as<String>();
  if (!req["apPass"].isNull())             cfg_->apPass = req["apPass"].as<String>();
  if (!req["apMaxConn"].isNull())          cfg_->apMaxConn = req["apMaxConn"].as<uint8_t>();
  if (!req["freeTrialEnabled"].isNull())   cfg_->freeTrialEnabled = req["freeTrialEnabled"].as<bool>();
  if (!req["freeTrialDurationS"].isNull()) cfg_->freeTrialDurationS = req["freeTrialDurationS"].as<uint32_t>();
  if (!req["freeTrialCooldownS"].isNull()) cfg_->freeTrialCooldownS = req["freeTrialCooldownS"].as<uint32_t>();
  if (!req["allowedDomains"].isNull())     cfg_->allowedDomains = req["allowedDomains"].as<String>();
  if (!req["gmtOffsetSec"].isNull())       cfg_->gmtOffsetSec = req["gmtOffsetSec"].as<int32_t>();
  if (!req["licenseGraceSec"].isNull())    cfg_->licenseGraceSec = req["licenseGraceSec"].as<uint32_t>();
  if (!req["enforceLicenseLock"].isNull()) cfg_->enforceLicenseLock = req["enforceLicenseLock"].as<bool>();

  storage_->saveConfig(*cfg_);
  sessions_->updateConfig(*cfg_);
  dns_->updateAllowedDomains(cfg_->allowedDomains);
  wifi_->setNtpConfig(cfg_->gmtOffsetSec);
  health_->updateConfig(*cfg_);
  firebase_->updateConfig(*cfg_, *secrets_);

  if (prevApSsid != cfg_->apSsid || prevApPass != cfg_->apPass || prevMax != cfg_->apMaxConn) {
    wifi_->reconfigureAp(cfg_->apSsid, cfg_->apPass, cfg_->apMaxConn);
  }

  JsonDocument doc; doc["ok"] = true;
  sendJson(200, doc);
}

void HttpPortalServer::handleFirebaseSave() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }

  cfg_->fbEnabled       = req["fbEnabled"] | false;
  cfg_->fbProjectId     = req["fbProjectId"] | cfg_->fbProjectId;
  cfg_->fbApiKey        = req["fbApiKey"] | cfg_->fbApiKey;
  cfg_->fbDbUrl         = req["fbDbUrl"] | cfg_->fbDbUrl;
  cfg_->fbAuthEmail     = req["fbAuthEmail"] | cfg_->fbAuthEmail;
  cfg_->fbSyncIntervalS = req["fbSyncIntervalS"] | cfg_->fbSyncIntervalS;
  if (!req["licenseGraceSec"].isNull())    cfg_->licenseGraceSec = req["licenseGraceSec"].as<uint32_t>();
  if (!req["enforceLicenseLock"].isNull()) cfg_->enforceLicenseLock = req["enforceLicenseLock"].as<bool>();

  String newPass = req["fbAuthPass"] | "";
  if (!newPass.isEmpty()) {
    secrets_->fbAuthPass = newPass;
    secrets_->fbRefreshToken = ""; // Force fresh sign-in
    storage_->saveSecrets(*secrets_);
  }
  storage_->saveConfig(*cfg_);
  firebase_->updateConfig(*cfg_, *secrets_);

  JsonDocument doc; doc["ok"] = true;
  sendJson(200, doc);
}

void HttpPortalServer::handleFirebaseTest() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  String msg;
  bool ok = firebase_->testConnection(msg);
  JsonDocument doc;
  doc["ok"] = ok;
  doc["message"] = msg;
  sendJson(ok ? 200 : 400, doc);
}

void HttpPortalServer::handleTelegramSave() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }

  cfg_->tgEnabled       = req["tgEnabled"] | false;
  cfg_->tgChatId        = req["tgChatId"] | cfg_->tgChatId;
  cfg_->tgNotifyOrders  = req["tgNotifyOrders"] | cfg_->tgNotifyOrders;
  cfg_->tgNotifyDevices = req["tgNotifyDevices"] | cfg_->tgNotifyDevices;
  cfg_->tgNotifyHealth  = req["tgNotifyHealth"] | cfg_->tgNotifyHealth;

  String newTok = req["tgBotToken"] | "";
  if (!newTok.isEmpty()) {
    secrets_->tgBotToken = newTok;
    storage_->saveSecrets(*secrets_);
  }
  storage_->saveConfig(*cfg_);
  telegram_->configure(*cfg_, secrets_->tgBotToken);
  health_->updateConfig(*cfg_);

  JsonDocument doc; doc["ok"] = true;
  sendJson(200, doc);
}

void HttpPortalServer::handleTelegramTest() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  deserializeJson(req, server_.arg("plain"));
  String tok = req["tgBotToken"] | "";
  String cid = req["tgChatId"] | cfg_->tgChatId;
  String err;
  bool ok = telegram_->sendTestMessage(tok, cid, err);
  JsonDocument doc;
  doc["ok"] = ok;
  doc["message"] = ok ? "Telegram test sent!" : err;
  sendJson(ok ? 200 : 400, doc);
}

void HttpPortalServer::handleWifiScan() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, false)) return;
  auto list = wifi_->scanNetworks();
  JsonDocument doc;
  doc["ok"] = true;
  JsonArray arr = doc["networks"].to<JsonArray>();
  for (const auto& n : list) {
    JsonObject obj = arr.add<JsonObject>();
    obj["ssid"] = n.ssid;
    obj["rssi"] = n.rssi;
    obj["channel"] = n.channel;
    obj["authMode"] = n.authMode;
  }
  sendJson(200, doc);
}

void HttpPortalServer::handleWifiConnect() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }
  cfg_->staSsid = req["ssid"] | "";
  cfg_->staPass = req["password"] | "";
  storage_->saveConfig(*cfg_);
  wifi_->connectSta(cfg_->staSsid, cfg_->staPass);
  JsonDocument doc; doc["ok"] = true;
  sendJson(200, doc);
}

void HttpPortalServer::handlePlansGet() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, false)) return;
  JsonDocument doc; doc["ok"] = true;
  JsonArray arr = doc["plans"].to<JsonArray>();
  for (const auto& p : sessions_->getPlans()) {
    JsonObject o = arr.add<JsonObject>();
    o["id"] = p.id;
    o["name"] = p.name;
    o["durationSec"] = p.durationSec;
    o["priceBdt"] = p.priceBdt;
    o["badge"] = p.badge;
    o["enabled"] = p.enabled;
  }
  sendJson(200, doc);
}

void HttpPortalServer::handlePlansSave() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }
  Plan p;
  p.id          = req["id"] | "";
  p.name        = req["name"] | "";
  p.durationSec = req["durationSec"] | 3600U;
  p.priceBdt    = req["priceBdt"] | 0U;
  p.badge       = req["badge"] | "";
  p.enabled     = req["enabled"] | true;

  String err;
  if (!sessions_->upsertPlan(p, err)) { sendError(400, err); return; }
  JsonDocument doc; doc["ok"] = true;
  sendJson(200, doc);
}

void HttpPortalServer::handlePlansDelete() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }
  bool ok = sessions_->deletePlan(req["id"] | "");
  JsonDocument doc; doc["ok"] = ok;
  sendJson(ok ? 200 : 404, doc);
}

void HttpPortalServer::handleVouchersGet() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, false)) return;
  String filter = server_.arg("status");
  JsonDocument doc; doc["ok"] = true;
  JsonArray arr = doc["vouchers"].to<JsonArray>();
  for (const auto& v : sessions_->getVouchers(filter)) {
    JsonObject o = arr.add<JsonObject>();
    o["code"] = v.code;
    o["planId"] = v.planId;
    o["durationSec"] = v.durationSec;
    o["priceBdt"] = v.priceBdt;
    o["status"] = v.status;
    o["boundMac"] = v.boundMac;
    o["note"] = v.note;
    o["createdEpoch"] = v.createdEpoch;
    o["expiresEpoch"] = v.expiresEpoch;
  }
  sendJson(200, doc);
}

void HttpPortalServer::handleVouchersCreate() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  if (isLicenseBlockedForAction()) {
    sendError(403, "License expired or suspended. Cannot generate vouchers.");
    return;
  }
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }
  String planId  = req["planId"] | "";
  uint16_t count = req["count"] | 1;
  String prefix  = req["prefix"] | "SNT";
  uint8_t rlen   = req["codeLength"] | 6;
  String note    = req["note"] | "";

  std::vector<Voucher> created;
  String err;
  if (!sessions_->generateVouchers(planId, count, prefix, rlen, note, created, err)) {
    sendError(400, err);
    return;
  }
  JsonDocument doc; doc["ok"] = true;
  JsonArray arr = doc["created"].to<JsonArray>();
  for (const auto& v : created) arr.add(v.code);
  sendJson(200, doc);
}

void HttpPortalServer::handleVouchersAction() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }
  String err;
  if (!sessions_->voucherAction(req["code"] | "", req["action"] | "", err)) {
    sendError(400, err);
    return;
  }
  JsonDocument doc; doc["ok"] = true;
  sendJson(200, doc);
}

void HttpPortalServer::handleOrdersGet() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, false)) return;
  JsonDocument doc; doc["ok"] = true;
  JsonArray arr = doc["orders"].to<JsonArray>();
  for (const auto& o : sessions_->getOrders()) {
    JsonObject obj = arr.add<JsonObject>();
    obj["id"] = o.id;
    obj["planId"] = o.planId;
    obj["planName"] = o.planName;
    obj["amountBdt"] = o.amountBdt;
    obj["method"] = o.method;
    obj["senderPhone"] = o.senderPhone;
    obj["trxId"] = o.trxId;
    obj["clientMac"] = o.clientMac;
    obj["clientIp"] = o.clientIp;
    obj["status"] = o.status;
    obj["issuedVoucher"] = o.issuedVoucher;
    obj["createdEpoch"] = o.createdEpoch;
  }
  sendJson(200, doc);
}

void HttpPortalServer::handleOrdersAction() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }
  PaymentOrder updated; String err;
  if (!sessions_->orderAction(req["id"] | "", req["action"] | "", updated, err)) {
    sendError(400, err);
    return;
  }
  JsonDocument doc;
  doc["ok"] = true;
  doc["status"] = updated.status;
  doc["issuedVoucher"] = updated.issuedVoucher;
  sendJson(200, doc);
}

void HttpPortalServer::handleWhitelistGet() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, false)) return;
  JsonDocument doc; doc["ok"] = true;
  JsonArray arr = doc["entries"].to<JsonArray>();
  for (const auto& e : sessions_->getWhitelist()) {
    JsonObject o = arr.add<JsonObject>();
    o["mac"] = e.mac; o["label"] = e.label; o["addedEpoch"] = e.addedEpoch;
  }
  sendJson(200, doc);
}

void HttpPortalServer::handleWhitelistSave() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }
  String err;
  if (!sessions_->upsertWhitelist(req["mac"] | "", req["label"] | "", err)) {
    sendError(400, err); return;
  }
  JsonDocument doc; doc["ok"] = true;
  sendJson(200, doc);
}

void HttpPortalServer::handleWhitelistDelete() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }
  bool ok = sessions_->deleteWhitelist(req["mac"] | "");
  JsonDocument doc; doc["ok"] = ok;
  sendJson(ok ? 200 : 404, doc);
}

void HttpPortalServer::handleBlacklistGet() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, false)) return;
  JsonDocument doc; doc["ok"] = true;
  JsonArray arr = doc["entries"].to<JsonArray>();
  for (const auto& e : sessions_->getBlacklist()) {
    JsonObject o = arr.add<JsonObject>();
    o["mac"] = e.mac; o["reason"] = e.label; o["addedEpoch"] = e.addedEpoch;
  }
  sendJson(200, doc);
}

void HttpPortalServer::handleBlacklistSave() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }
  String err;
  if (!sessions_->upsertBlacklist(req["mac"] | "", req["reason"] | "", err)) {
    sendError(400, err); return;
  }
  JsonDocument doc; doc["ok"] = true;
  sendJson(200, doc);
}

void HttpPortalServer::handleBlacklistDelete() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  if (deserializeJson(req, server_.arg("plain"))) { sendError(400, "Invalid JSON."); return; }
  bool ok = sessions_->deleteBlacklist(req["mac"] | "");
  JsonDocument doc; doc["ok"] = ok;
  sendJson(ok ? 200 : 404, doc);
}

void HttpPortalServer::handleLicenseStatus() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, false)) return;
  LicenseState lic = firebase_->getLicenseState();
  JsonDocument doc;
  doc["ok"] = true;
  doc["configured"] = lic.configured;
  doc["approved"] = lic.approved;
  doc["expired"] = lic.expired;
  doc["offlineGrace"] = lic.offlineGrace;
  doc["status"] = lic.status;
  doc["planTier"] = lic.planTier;
  doc["validUntil"] = lic.validUntil;
  doc["lastSyncEpoch"] = lic.lastSyncEpoch;
  doc["lastError"] = lic.lastError;
  doc["enforceLicenseLock"] = cfg_->enforceLicenseLock;
  doc["tokenActive"] = firebase_->isTokenActive();
  sendJson(200, doc);
}

void HttpPortalServer::handleReboot() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  health_->scheduleReboot(1500);
  JsonDocument doc; doc["ok"] = true; doc["message"] = "Rebooting in 1.5s...";
  sendJson(200, doc);
}

void HttpPortalServer::handleFactoryReset() {
  AdminSessionEntry sess;
  if (!requireAdmin(sess, true)) return;
  JsonDocument req;
  deserializeJson(req, server_.arg("plain"));
  String mode = req["mode"] | "config";
  bool full = (mode == "full");
  health_->scheduleReset(full, 1500);
  JsonDocument doc;
  doc["ok"] = true;
  doc["message"] = full ? "Full reset scheduled." : "Config reset scheduled.";
  sendJson(200, doc);
}
