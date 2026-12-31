#include "storage_fs.h"
#include "app_version.h"

#include <LittleFS.h>
#include <Preferences.h>
#include <esp_mac.h>
#include <time.h>

namespace {
constexpr const char* NVS_NS          = "santo_sec";
constexpr const char* PATH_CONFIG     = "/cfg/config.json";
constexpr const char* PATH_PLANS      = "/data/plans.json";
constexpr const char* PATH_VOUCHERS   = "/data/vouchers.json";
constexpr const char* PATH_ORDERS     = "/data/orders.json";
constexpr const char* PATH_TRIALS     = "/data/trials.json";
constexpr const char* PATH_WHITELIST  = "/data/whitelist.json";
constexpr const char* PATH_BLACKLIST  = "/data/blacklist.json";
constexpr const char* PATH_SESSIONS   = "/data/sessions.json";
constexpr const char* PATH_TMP        = "/cfg/.write.tmp";
} // namespace

String getSantoDeviceId() {
  uint64_t efuseMac = ESP.getEfuseMac();
  char buf[24];
  snprintf(buf, sizeof(buf), "%s-%04X%08X",
           DEVICE_ID_PREFIX,
           static_cast<unsigned int>((efuseMac >> 32) & 0xFFFFU),
           static_cast<unsigned int>(efuseMac & 0xFFFFFFFFU));
  return String(buf);
}

String normalizeMac(const String& raw) {
  String hex;
  hex.reserve(12);
  for (size_t i = 0; i < raw.length(); ++i) {
    char c = raw[i];
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
      hex += static_cast<char>(toupper(static_cast<unsigned char>(c)));
    }
  }
  if (hex.length() != 12) return "";
  char out[18];
  snprintf(out, sizeof(out), "%c%c:%c%c:%c%c:%c%c:%c%c:%c%c",
           hex[0], hex[1], hex[2], hex[3], hex[4], hex[5],
           hex[6], hex[7], hex[8], hex[9], hex[10], hex[11]);
  return String(out);
}

bool isValidMac(const String& mac) {
  String n = normalizeMac(mac);
  return n.length() == 17 && n != "00:00:00:00:00:00" && n != "FF:FF:FF:FF:FF:FF";
}

String macBytesToStr(const uint8_t mac[6]) {
  char buf[18];
  snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return String(buf);
}

bool parseMacStr(const String& macStr, uint8_t out[6]) {
  String n = normalizeMac(macStr);
  if (n.length() != 17) return false;
  unsigned int b[6] = {0};
  if (sscanf(n.c_str(), "%02X:%02X:%02X:%02X:%02X:%02X",
             &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
    return false;
  }
  for (int i = 0; i < 6; ++i) out[i] = static_cast<uint8_t>(b[i]);
  return true;
}

String formatIpU32(uint32_t ipNetOrder) {
  const uint8_t* p = reinterpret_cast<const uint8_t*>(&ipNetOrder);
  char buf[16];
  snprintf(buf, sizeof(buf), "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
  return String(buf);
}

String escapeJsonHtmlSafe(const String& in) {
  String out;
  out.reserve(in.length());
  for (size_t i = 0; i < in.length(); ++i) {
    char c = in[i];
    if (c == '<') out += "&lt;";
    else if (c == '>') out += "&gt;";
    else out += c;
  }
  return out;
}

bool isTimeSynced() {
  return time(nullptr) > 1700000000LL; // After Nov 2023
}

int64_t currentEpoch() {
  return static_cast<int64_t>(time(nullptr));
}

bool StorageManager::begin() {
  if (!fsMutex_) fsMutex_ = xSemaphoreCreateMutex();
  // Never auto-format on transient mount failure — protect paid vouchers.
  mounted_ = LittleFS.begin(false, "/littlefs", 10, "spiffs");
  if (!mounted_) {
    Serial.println("[FS] LittleFS mount failed. Attempting one-time format for fresh flash...");
    mounted_ = LittleFS.begin(true, "/littlefs", 10, "spiffs");
  }
  if (!mounted_) {
    Serial.println("[FS] CRITICAL: LittleFS unavailable!");
    return false;
  }
  ensureDirs();
  Serial.printf("[FS] LittleFS OK (used=%u / total=%u bytes)\n", usedBytes(), totalBytes());
  return true;
}

bool StorageManager::ensureDirs() {
  if (!LittleFS.exists("/cfg"))  LittleFS.mkdir("/cfg");
  if (!LittleFS.exists("/data")) LittleFS.mkdir("/data");
  if (!LittleFS.exists("/www"))  LittleFS.mkdir("/www");
  return true;
}

bool StorageManager::writeJsonAtomic(const char* path, const JsonDocument& doc) {
  if (!mounted_ || !fsMutex_) return false;
  if (xSemaphoreTake(fsMutex_, pdMS_TO_TICKS(5000)) != pdTRUE) return false;

  bool ok = false;
  File f = LittleFS.open(PATH_TMP, "w");
  if (f) {
    size_t written = serializeJson(doc, f);
    f.flush();
    f.close();
    if (written > 0) {
      if (LittleFS.exists(path)) LittleFS.remove(path);
      ok = LittleFS.rename(PATH_TMP, path);
    }
    if (!ok) LittleFS.remove(PATH_TMP);
  }
  xSemaphoreGive(fsMutex_);
  if (!ok) Serial.printf("[FS] Atomic write failed for %s\n", path);
  return ok;
}

bool StorageManager::readJsonFile(const char* path, JsonDocument& outDoc) {
  if (!mounted_ || !fsMutex_) return false;
  if (xSemaphoreTake(fsMutex_, pdMS_TO_TICKS(5000)) != pdTRUE) return false;

  bool ok = false;
  if (LittleFS.exists(path)) {
    File f = LittleFS.open(path, "r");
    if (f) {
      DeserializationError err = deserializeJson(outDoc, f);
      f.close();
      ok = !err;
      if (!ok) Serial.printf("[FS] JSON parse error in %s: %s\n", path, err.c_str());
    }
  }
  xSemaphoreGive(fsMutex_);
  return ok;
}

bool StorageManager::loadConfig(AppConfig& outCfg) {
  JsonDocument doc;
  if (!readJsonFile(PATH_CONFIG, doc)) {
    saveConfig(outCfg);
    return true;
  }
  outCfg.portalTitle        = doc["portalTitle"] | outCfg.portalTitle;
  outCfg.heroBadge          = doc["heroBadge"] | outCfg.heroBadge;
  outCfg.heroTitle          = doc["heroTitle"] | outCfg.heroTitle;
  outCfg.noticeText         = doc["noticeText"] | outCfg.noticeText;
  outCfg.devCreditText      = doc["devCreditText"] | outCfg.devCreditText;
  outCfg.devCreditUrl       = doc["devCreditUrl"] | outCfg.devCreditUrl;
  outCfg.supportPhone       = doc["supportPhone"] | "";
  outCfg.bkashNumber        = doc["bkashNumber"] | "";
  outCfg.nagadNumber        = doc["nagadNumber"] | "";
  outCfg.rocketNumber       = doc["rocketNumber"] | "";
  outCfg.apSsid             = doc["apSsid"] | outCfg.apSsid;
  outCfg.apPass             = doc["apPass"] | "";
  outCfg.apMaxConn          = doc["apMaxConn"] | outCfg.apMaxConn;
  outCfg.staSsid            = doc["staSsid"] | "";
  outCfg.staPass            = doc["staPass"] | "";
  outCfg.freeTrialEnabled   = doc["freeTrialEnabled"] | false;
  outCfg.freeTrialDurationS = doc["freeTrialDurationS"] | 600U;
  outCfg.freeTrialCooldownS = doc["freeTrialCooldownS"] | 86400U;
  outCfg.allowedDomains     = doc["allowedDomains"] | outCfg.allowedDomains;
  outCfg.fbEnabled          = doc["fbEnabled"] | false;
  outCfg.fbProjectId        = doc["fbProjectId"] | "";
  outCfg.fbApiKey           = doc["fbApiKey"] | "";
  outCfg.fbDbUrl            = doc["fbDbUrl"] | "";
  outCfg.fbAuthEmail        = doc["fbAuthEmail"] | "";
  outCfg.fbSyncIntervalS    = doc["fbSyncIntervalS"] | 180U;
  outCfg.licenseGraceSec    = doc["licenseGraceSec"] | 604800U;
  outCfg.enforceLicenseLock = doc["enforceLicenseLock"] | false;
  outCfg.tgEnabled          = doc["tgEnabled"] | false;
  outCfg.tgChatId           = doc["tgChatId"] | "";
  outCfg.tgNotifyOrders     = doc["tgNotifyOrders"] | true;
  outCfg.tgNotifyDevices    = doc["tgNotifyDevices"] | true;
  outCfg.tgNotifyHealth     = doc["tgNotifyHealth"] | true;
  outCfg.gmtOffsetSec       = doc["gmtOffsetSec"] | 21600;
  return true;
}

bool StorageManager::saveConfig(const AppConfig& cfg) {
  JsonDocument doc;
  doc["portalTitle"]        = cfg.portalTitle;
  doc["heroBadge"]          = cfg.heroBadge;
  doc["heroTitle"]          = cfg.heroTitle;
  doc["noticeText"]         = cfg.noticeText;
  doc["devCreditText"]      = cfg.devCreditText;
  doc["devCreditUrl"]       = cfg.devCreditUrl;
  doc["supportPhone"]       = cfg.supportPhone;
  doc["bkashNumber"]        = cfg.bkashNumber;
  doc["nagadNumber"]        = cfg.nagadNumber;
  doc["rocketNumber"]       = cfg.rocketNumber;
  doc["apSsid"]             = cfg.apSsid;
  doc["apPass"]             = cfg.apPass;
  doc["apMaxConn"]          = cfg.apMaxConn;
  doc["staSsid"]            = cfg.staSsid;
  doc["staPass"]            = cfg.staPass;
  doc["freeTrialEnabled"]   = cfg.freeTrialEnabled;
  doc["freeTrialDurationS"] = cfg.freeTrialDurationS;
  doc["freeTrialCooldownS"] = cfg.freeTrialCooldownS;
  doc["allowedDomains"]     = cfg.allowedDomains;
  doc["fbEnabled"]          = cfg.fbEnabled;
  doc["fbProjectId"]        = cfg.fbProjectId;
  doc["fbApiKey"]           = cfg.fbApiKey;
  doc["fbDbUrl"]            = cfg.fbDbUrl;
  doc["fbAuthEmail"]        = cfg.fbAuthEmail;
  doc["fbSyncIntervalS"]    = cfg.fbSyncIntervalS;
  doc["licenseGraceSec"]    = cfg.licenseGraceSec;
  doc["enforceLicenseLock"] = cfg.enforceLicenseLock;
  doc["tgEnabled"]          = cfg.tgEnabled;
  doc["tgChatId"]           = cfg.tgChatId;
  doc["tgNotifyOrders"]     = cfg.tgNotifyOrders;
  doc["tgNotifyDevices"]    = cfg.tgNotifyDevices;
  doc["tgNotifyHealth"]     = cfg.tgNotifyHealth;
  doc["gmtOffsetSec"]       = cfg.gmtOffsetSec;
  return writeJsonAtomic(PATH_CONFIG, doc);
}

bool StorageManager::loadSecrets(SecretConfig& outSec) {
  Preferences prefs;
  if (!prefs.begin(NVS_NS, true)) return false;
  outSec.adminSaltHex       = prefs.getString("adm_salt", "");
  outSec.adminPassHashHex   = prefs.getString("adm_hash", "");
  outSec.fbAuthPass         = prefs.getString("fb_pass", "");
  outSec.fbRefreshToken     = prefs.getString("fb_rtok", "");
  outSec.tgBotToken         = prefs.getString("tg_tok", "");
  outSec.lastLicenseOkEpoch = prefs.getLong64("lic_ok", 0);
  prefs.end();
  return true;
}

bool StorageManager::saveSecrets(const SecretConfig& sec) {
  Preferences prefs;
  if (!prefs.begin(NVS_NS, false)) return false;
  prefs.putString("adm_salt", sec.adminSaltHex);
  prefs.putString("adm_hash", sec.adminPassHashHex);
  prefs.putString("fb_pass", sec.fbAuthPass);
  prefs.putString("fb_rtok", sec.fbRefreshToken);
  prefs.putString("tg_tok", sec.tgBotToken);
  prefs.putLong64("lic_ok", sec.lastLicenseOkEpoch);
  prefs.end();
  return true;
}

void StorageManager::seedDefaultPlans(std::vector<Plan>& plans) {
  plans.clear();
  plans.push_back({"plan_1h",  "1 Hour Express",  3600,    10,  "Quick",   true});
  plans.push_back({"plan_24h", "24 Hours Daily",  86400,   30,  "Popular", true});
  plans.push_back({"plan_7d",  "7 Days Weekly",   604800,  150, "Value",   true});
  plans.push_back({"plan_30d", "30 Days Monthly", 2592000, 450, "Best",    true});
}

bool StorageManager::loadPlans(std::vector<Plan>& out) {
  out.clear();
  JsonDocument doc;
  if (!readJsonFile(PATH_PLANS, doc) || !doc.is<JsonArray>()) {
    seedDefaultPlans(out);
    savePlans(out);
    return true;
  }
  for (JsonObject obj : doc.as<JsonArray>()) {
    Plan p;
    p.id          = obj["id"] | "";
    p.name        = obj["name"] | "";
    p.durationSec = obj["durationSec"] | 3600U;
    p.priceBdt    = obj["priceBdt"] | 0U;
    p.badge       = obj["badge"] | "";
    p.enabled     = obj["enabled"] | true;
    if (!p.id.isEmpty() && out.size() < MAX_PLANS) out.push_back(p);
  }
  if (out.empty()) {
    seedDefaultPlans(out);
    savePlans(out);
  }
  return true;
}

bool StorageManager::savePlans(const std::vector<Plan>& items) {
  JsonDocument doc;
  JsonArray arr = doc.to<JsonArray>();
  for (const auto& p : items) {
    JsonObject obj = arr.add<JsonObject>();
    obj["id"]          = p.id;
    obj["name"]        = p.name;
    obj["durationSec"] = p.durationSec;
    obj["priceBdt"]    = p.priceBdt;
    obj["badge"]       = p.badge;
    obj["enabled"]     = p.enabled;
  }
  return writeJsonAtomic(PATH_PLANS, doc);
}

bool StorageManager::loadVouchers(std::vector<Voucher>& out) {
  out.clear();
  JsonDocument doc;
  if (!readJsonFile(PATH_VOUCHERS, doc) || !doc.is<JsonArray>()) return true;
  for (JsonObject obj : doc.as<JsonArray>()) {
    Voucher v;
    v.code           = obj["code"] | "";
    v.planId         = obj["planId"] | "";
    v.durationSec    = obj["durationSec"] | 3600U;
    v.priceBdt       = obj["priceBdt"] | 0U;
    v.status         = obj["status"] | "unused";
    v.boundMac       = obj["boundMac"] | "";
    v.note           = obj["note"] | "";
    v.createdEpoch   = obj["createdEpoch"] | 0LL;
    v.activatedEpoch = obj["activatedEpoch"] | 0LL;
    v.expiresEpoch   = obj["expiresEpoch"] | 0LL;
    v.syncedCloud    = obj["syncedCloud"] | false;
    if (!v.code.isEmpty() && out.size() < MAX_VOUCHERS) out.push_back(v);
  }
  return true;
}

bool StorageManager::saveVouchers(const std::vector<Voucher>& items) {
  JsonDocument doc;
  JsonArray arr = doc.to<JsonArray>();
  for (const auto& v : items) {
    JsonObject obj = arr.add<JsonObject>();
    obj["code"]           = v.code;
    obj["planId"]         = v.planId;
    obj["durationSec"]    = v.durationSec;
    obj["priceBdt"]       = v.priceBdt;
    obj["status"]         = v.status;
    obj["boundMac"]       = v.boundMac;
    obj["note"]           = v.note;
    obj["createdEpoch"]   = v.createdEpoch;
    obj["activatedEpoch"] = v.activatedEpoch;
    obj["expiresEpoch"]   = v.expiresEpoch;
    obj["syncedCloud"]    = v.syncedCloud;
  }
  return writeJsonAtomic(PATH_VOUCHERS, doc);
}

bool StorageManager::loadOrders(std::vector<PaymentOrder>& out) {
  out.clear();
  JsonDocument doc;
  if (!readJsonFile(PATH_ORDERS, doc) || !doc.is<JsonArray>()) return true;
  for (JsonObject obj : doc.as<JsonArray>()) {
    PaymentOrder o;
    o.id            = obj["id"] | "";
    o.planId        = obj["planId"] | "";
    o.planName      = obj["planName"] | "";
    o.amountBdt     = obj["amountBdt"] | 0U;
    o.method        = obj["method"] | "";
    o.senderPhone   = obj["senderPhone"] | "";
    o.trxId         = obj["trxId"] | "";
    o.clientMac     = obj["clientMac"] | "";
    o.clientIp      = obj["clientIp"] | "";
    o.status        = obj["status"] | "pending";
    o.issuedVoucher = obj["issuedVoucher"] | "";
    o.createdEpoch  = obj["createdEpoch"] | 0LL;
    o.updatedEpoch  = obj["updatedEpoch"] | 0LL;
    o.syncedCloud   = obj["syncedCloud"] | false;
    if (!o.id.isEmpty() && out.size() < MAX_ORDERS) out.push_back(o);
  }
  return true;
}

bool StorageManager::saveOrders(const std::vector<PaymentOrder>& items) {
  JsonDocument doc;
  JsonArray arr = doc.to<JsonArray>();
  for (const auto& o : items) {
    JsonObject obj = arr.add<JsonObject>();
    obj["id"]            = o.id;
    obj["planId"]        = o.planId;
    obj["planName"]      = o.planName;
    obj["amountBdt"]     = o.amountBdt;
    obj["method"]        = o.method;
    obj["senderPhone"]   = o.senderPhone;
    obj["trxId"]         = o.trxId;
    obj["clientMac"]     = o.clientMac;
    obj["clientIp"]      = o.clientIp;
    obj["status"]        = o.status;
    obj["issuedVoucher"] = o.issuedVoucher;
    obj["createdEpoch"]  = o.createdEpoch;
    obj["updatedEpoch"]  = o.updatedEpoch;
    obj["syncedCloud"]   = o.syncedCloud;
  }
  return writeJsonAtomic(PATH_ORDERS, doc);
}

bool StorageManager::loadTrials(std::vector<TrialRecord>& out) {
  out.clear();
  JsonDocument doc;
  if (!readJsonFile(PATH_TRIALS, doc) || !doc.is<JsonArray>()) return true;
  for (JsonObject obj : doc.as<JsonArray>()) {
    TrialRecord t;
    t.mac           = obj["mac"] | "";
    t.lastUsedEpoch = obj["lastUsedEpoch"] | 0LL;
    t.usesCount     = obj["usesCount"] | 0U;
    if (!t.mac.isEmpty() && out.size() < MAX_TRIALS) out.push_back(t);
  }
  return true;
}

bool StorageManager::saveTrials(const std::vector<TrialRecord>& items) {
  JsonDocument doc;
  JsonArray arr = doc.to<JsonArray>();
  for (const auto& t : items) {
    JsonObject obj = arr.add<JsonObject>();
    obj["mac"]           = t.mac;
    obj["lastUsedEpoch"] = t.lastUsedEpoch;
    obj["usesCount"]     = t.usesCount;
  }
  return writeJsonAtomic(PATH_TRIALS, doc);
}

bool StorageManager::loadWhitelist(std::vector<ListEntry>& out) {
  out.clear();
  JsonDocument doc;
  if (!readJsonFile(PATH_WHITELIST, doc) || !doc.is<JsonArray>()) return true;
  for (JsonObject obj : doc.as<JsonArray>()) {
    ListEntry e;
    e.mac        = normalizeMac(obj["mac"] | "");
    e.label      = obj["label"] | "";
    e.addedEpoch = obj["addedEpoch"] | 0LL;
    if (!e.mac.isEmpty() && out.size() < MAX_WHITELIST) out.push_back(e);
  }
  return true;
}

bool StorageManager::saveWhitelist(const std::vector<ListEntry>& items) {
  JsonDocument doc;
  JsonArray arr = doc.to<JsonArray>();
  for (const auto& e : items) {
    JsonObject obj = arr.add<JsonObject>();
    obj["mac"]        = e.mac;
    obj["label"]      = e.label;
    obj["addedEpoch"] = e.addedEpoch;
  }
  return writeJsonAtomic(PATH_WHITELIST, doc);
}

bool StorageManager::loadBlacklist(std::vector<ListEntry>& out) {
  out.clear();
  JsonDocument doc;
  if (!readJsonFile(PATH_BLACKLIST, doc) || !doc.is<JsonArray>()) return true;
  for (JsonObject obj : doc.as<JsonArray>()) {
    ListEntry e;
    e.mac        = normalizeMac(obj["mac"] | "");
    e.label      = obj["label"] | "";
    e.addedEpoch = obj["addedEpoch"] | 0LL;
    if (!e.mac.isEmpty() && out.size() < MAX_BLACKLIST) out.push_back(e);
  }
  return true;
}

bool StorageManager::saveBlacklist(const std::vector<ListEntry>& items) {
  JsonDocument doc;
  JsonArray arr = doc.to<JsonArray>();
  for (const auto& e : items) {
    JsonObject obj = arr.add<JsonObject>();
    obj["mac"]        = e.mac;
    obj["label"]      = e.label;
    obj["addedEpoch"] = e.addedEpoch;
  }
  return writeJsonAtomic(PATH_BLACKLIST, doc);
}

bool StorageManager::loadSessions(std::vector<ActiveSession>& out) {
  out.clear();
  JsonDocument doc;
  if (!readJsonFile(PATH_SESSIONS, doc) || !doc.is<JsonArray>()) return true;
  for (JsonObject obj : doc.as<JsonArray>()) {
    ActiveSession s;
    s.mac          = normalizeMac(obj["mac"] | "");
    s.ipAddr       = obj["ipAddr"] | 0U;
    s.ipStr        = obj["ipStr"] | "";
    s.source       = obj["source"] | "voucher";
    s.refCode      = obj["refCode"] | "";
    s.planName     = obj["planName"] | "";
    s.startedEpoch = obj["startedEpoch"] | 0LL;
    s.expiresEpoch = obj["expiresEpoch"] | 0LL;
    s.lastSeenMs   = millis();
    if (!s.mac.isEmpty() && out.size() < MAX_SESSIONS) out.push_back(s);
  }
  return true;
}

bool StorageManager::saveSessions(const std::vector<ActiveSession>& items) {
  JsonDocument doc;
  JsonArray arr = doc.to<JsonArray>();
  for (const auto& s : items) {
    JsonObject obj = arr.add<JsonObject>();
    obj["mac"]          = s.mac;
    obj["ipAddr"]       = s.ipAddr;
    obj["ipStr"]        = s.ipStr;
    obj["source"]       = s.source;
    obj["refCode"]      = s.refCode;
    obj["planName"]     = s.planName;
    obj["startedEpoch"] = s.startedEpoch;
    obj["expiresEpoch"] = s.expiresEpoch;
  }
  return writeJsonAtomic(PATH_SESSIONS, doc);
}

bool StorageManager::resetConfigOnly() {
  if (mounted_ && LittleFS.exists(PATH_CONFIG)) {
    LittleFS.remove(PATH_CONFIG);
  }
  Preferences prefs;
  if (prefs.begin(NVS_NS, false)) {
    prefs.remove("adm_salt");
    prefs.remove("adm_hash");
    prefs.end();
  }
  return true;
}

bool StorageManager::factoryResetAll() {
  Preferences prefs;
  if (prefs.begin(NVS_NS, false)) {
    prefs.clear();
    prefs.end();
  }
  if (mounted_) {
    const char* files[] = {
      PATH_CONFIG, PATH_PLANS, PATH_VOUCHERS, PATH_ORDERS,
      PATH_TRIALS, PATH_WHITELIST, PATH_BLACKLIST, PATH_SESSIONS
    };
    for (const char* p : files) {
      if (LittleFS.exists(p)) LittleFS.remove(p);
    }
  }
  return true;
}

uint32_t StorageManager::totalBytes() const {
  return mounted_ ? static_cast<uint32_t>(LittleFS.totalBytes()) : 0U;
}

uint32_t StorageManager::usedBytes() const {
  return mounted_ ? static_cast<uint32_t>(LittleFS.usedBytes()) : 0U;
}
