#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include <vector>
#include "config_schema.h"

class StorageManager {
 public:
  bool begin();
  bool isMounted() const { return mounted_; }

  // Config & secrets
  bool loadConfig(AppConfig& outCfg);
  bool saveConfig(const AppConfig& cfg);
  bool loadSecrets(SecretConfig& outSec);
  bool saveSecrets(const SecretConfig& sec);

  // Domain datasets (LittleFS atomic writes)
  bool loadPlans(std::vector<Plan>& out);
  bool savePlans(const std::vector<Plan>& items);

  bool loadVouchers(std::vector<Voucher>& out);
  bool saveVouchers(const std::vector<Voucher>& items);

  bool loadOrders(std::vector<PaymentOrder>& out);
  bool saveOrders(const std::vector<PaymentOrder>& items);

  bool loadTrials(std::vector<TrialRecord>& out);
  bool saveTrials(const std::vector<TrialRecord>& items);

  bool loadWhitelist(std::vector<ListEntry>& out);
  bool saveWhitelist(const std::vector<ListEntry>& items);

  bool loadBlacklist(std::vector<ListEntry>& out);
  bool saveBlacklist(const std::vector<ListEntry>& items);

  bool loadSessions(std::vector<ActiveSession>& out);
  bool saveSessions(const std::vector<ActiveSession>& items);

  // Resets
  bool resetConfigOnly();
  bool factoryResetAll();

  // Stats
  uint32_t totalBytes() const;
  uint32_t usedBytes() const;

 private:
  bool mounted_ = false;
  SemaphoreHandle_t fsMutex_ = nullptr;

  bool ensureDirs();
  bool writeJsonAtomic(const char* path, const JsonDocument& doc);
  bool readJsonFile(const char* path, JsonDocument& outDoc);
  void seedDefaultPlans(std::vector<Plan>& plans);
};
