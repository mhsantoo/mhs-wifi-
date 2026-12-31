#include "health_monitor.h"
#include "app_version.h"

#include <esp_heap_caps.h>

bool HealthMonitor::begin(StorageManager& storage, WifiNaptManager& wifi,
                          TelegramClient& tg, const AppConfig& cfg) {
  storage_ = &storage;
  wifi_    = &wifi;
  tg_      = &tg;
  cfg_     = cfg;

  pinMode(PIN_STATUS_LED, OUTPUT);
  digitalWrite(PIN_STATUS_LED, LOW);
  pinMode(PIN_RESET_BTN, INPUT_PULLUP);

  stats_.flashSizeBytes = ESP.getFlashChipSize();
  stats_.totalPsram     = ESP.getPsramSize();
  return true;
}

void HealthMonitor::updateConfig(const AppConfig& cfg) {
  cfg_ = cfg;
}

void HealthMonitor::recordLoopLatency(uint32_t elapsedMs) {
  if (elapsedMs > stats_.maxLoopLatencyMs) {
    stats_.maxLoopLatencyMs = elapsedMs;
  }
}

void HealthMonitor::scheduleReboot(uint32_t delayMs) {
  pendingReboot_ = true;
  actionAtMs_ = millis() + delayMs;
}

void HealthMonitor::scheduleReset(bool fullWipe, uint32_t delayMs) {
  pendingReset_ = true;
  pendingFullReset_ = fullWipe;
  actionAtMs_ = millis() + delayMs;
}

HealthStats HealthMonitor::getStats() const {
  return stats_;
}

void HealthMonitor::updateLed(uint32_t nowMs) {
  if (pendingReset_ || btnWasPressed_) {
    if (nowMs - lastLedMs_ >= 100UL) {
      lastLedMs_ = nowMs;
      ledState_ = !ledState_;
      digitalWrite(PIN_STATUS_LED, ledState_ ? HIGH : LOW);
    }
    return;
  }
  if (wifi_ && wifi_->isWanUp()) {
    digitalWrite(PIN_STATUS_LED, HIGH);
  } else {
    if (nowMs - lastLedMs_ >= 600UL) {
      lastLedMs_ = nowMs;
      ledState_ = !ledState_;
      digitalWrite(PIN_STATUS_LED, ledState_ ? HIGH : LOW);
    }
  }
}

void HealthMonitor::checkResetButton(uint32_t nowMs) {
  bool pressed = (digitalRead(PIN_RESET_BTN) == LOW);
  if (pressed && !btnWasPressed_) {
    btnWasPressed_ = true;
    btnPressStartMs_ = nowMs;
  } else if (!pressed && btnWasPressed_) {
    uint32_t heldMs = nowMs - btnPressStartMs_;
    btnWasPressed_ = false;
    if (heldMs >= BTN_FULL_RESET_MS) {
      Serial.println("[BTN] 10s hold detected -> Full factory reset!");
      scheduleReset(true, 300);
    } else if (heldMs >= BTN_CONFIG_RESET_MS) {
      Serial.println("[BTN] 5s hold detected -> Config reset (preserving vouchers)!");
      scheduleReset(false, 300);
    }
  }
}

void HealthMonitor::checkHeap(uint32_t nowMs) {
  if (nowMs - lastHeapCheckMs_ < 5000UL) return;
  lastHeapCheckMs_ = nowMs;

  stats_.uptimeSec        = nowMs / 1000UL;
  stats_.freeHeap         = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
  stats_.minFreeHeap      = heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL);
  stats_.largestHeapBlock = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL);
  stats_.freePsram        = ESP.getFreePsram();
  stats_.fsTotalBytes     = storage_ ? storage_->totalBytes() : 0;
  stats_.fsUsedBytes      = storage_ ? storage_->usedBytes() : 0;
  stats_.apClients        = wifi_ ? wifi_->apClientCount() : 0;
  stats_.wanUp            = wifi_ ? wifi_->isWanUp() : false;
  stats_.ntpSynced        = wifi_ ? wifi_->isNtpSynced() : false;
  stats_.naptActive       = wifi_ ? wifi_->isNaptActive() : false;
  stats_.staRssi          = wifi_ ? wifi_->staRssi() : 0;

  bool lowHeap = (stats_.freeHeap < 24576U) || (stats_.largestHeapBlock < 12288U);
  stats_.criticalAlert = lowHeap;

  if (lowHeap && (nowMs - lastAlertSentMs_ > 300000UL)) {
    lastAlertSentMs_ = nowMs;
    Serial.printf("[HEALTH] LOW HEAP free=%u largest=%u\n",
                  stats_.freeHeap, stats_.largestHeapBlock);
    if (cfg_.tgNotifyHealth && tg_) {
      String msg = String(FW_BRAND) + " HEALTH ALERT\nFree internal heap: " +
                   stats_.freeHeap + " B\nLargest block: " + stats_.largestHeapBlock +
                   " B\nClients: " + stats_.apClients;
      tg_->enqueueMessage(msg);
    }
  }
  if (stats_.freeHeap < 12288U) {
    Serial.println("[HEALTH] CRITICAL heap exhaustion -> scheduling recovery reboot!");
    scheduleReboot(500);
  }
}

void HealthMonitor::tick() {
  uint32_t now = millis();
  checkResetButton(now);
  updateLed(now);
  checkHeap(now);

  if (pendingReset_ && static_cast<int32_t>(now - actionAtMs_) >= 0) {
    pendingReset_ = false;
    if (storage_) {
      if (pendingFullReset_) storage_->factoryResetAll();
      else storage_->resetConfigOnly();
    }
    delay(200);
    ESP.restart();
  }
  if (pendingReboot_ && static_cast<int32_t>(now - actionAtMs_) >= 0) {
    pendingReboot_ = false;
    delay(100);
    ESP.restart();
  }
}
