#pragma once

#include <Arduino.h>
#include "config_schema.h"
#include "storage_fs.h"
#include "wifi_napt.h"
#include "telegram_client.h"

class HealthMonitor {
 public:
  bool begin(StorageManager& storage, WifiNaptManager& wifi, TelegramClient& tg,
             const AppConfig& cfg);
  void updateConfig(const AppConfig& cfg);
  void recordLoopLatency(uint32_t elapsedMs);
  void tick(); // LED blink, GPIO0 hold detection, heap watchdog

  HealthStats getStats() const;
  void scheduleReboot(uint32_t delayMs);
  void scheduleReset(bool fullWipe, uint32_t delayMs);

 private:
  StorageManager* storage_ = nullptr;
  WifiNaptManager* wifi_ = nullptr;
  TelegramClient* tg_ = nullptr;
  AppConfig cfg_;

  HealthStats stats_;
  uint32_t lastLedMs_       = 0;
  bool     ledState_        = false;
  uint32_t btnPressStartMs_ = 0;
  bool     btnWasPressed_   = false;
  uint32_t lastHeapCheckMs_ = 0;
  uint32_t lastAlertSentMs_ = 0;

  bool     pendingReboot_    = false;
  bool     pendingReset_     = false;
  bool     pendingFullReset_ = false;
  uint32_t actionAtMs_       = 0;

  void updateLed(uint32_t nowMs);
  void checkResetButton(uint32_t nowMs);
  void checkHeap(uint32_t nowMs);
};
